"""Read-only package inventory derived from preserved SBOM observations.

The catalog streams narrow component rows rather than loading SBOM documents or
analysis evidence for every package. Inventory means the latest completed,
unarchived snapshot per service/environment, never proof of a live deployment.
"""
from __future__ import annotations

import base64
import json
import re
from collections import defaultdict
from functools import lru_cache
from urllib.parse import parse_qsl, quote, unquote, urlencode

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from .db import get_db
from .models import (
    AnalysisRevision,
    Environment,
    JobState,
    ProcessingState,
    Release,
    RunComponent,
    RunComponentCorrection,
    SbomRun,
    Service,
)
from .package_metadata import iso
from .project_catalog_models import NativeReanalysisPending
from .security import environment_scope, require_permission

router = APIRouter(prefix="/api/v1/libraries", tags=["Library inventory"])
RELATED_RUN_LIMIT = 1000
RELATED_RECORD_LIMIT = 200


# ponytail: pure string transform; one entry per distinct component identity.
@lru_cache(maxsize=65536)
def package_coordinate(purl: str, component_type: str = "library", group: str = "", name: str = "") -> str:
    """Remove only a PURL version, retaining distro, architecture and subpath."""
    if purl.startswith("pkg:"):
        path, _, subpath = purl.partition("#")
        path, _, qualifiers = path.partition("?")
        version_at = path.rfind("@")
        if version_at > path.rfind("/"):
            path = path[:version_at]
        ecosystem, slash, coordinates = path[4:].partition("/")
        if slash and coordinates:
            ecosystem = ecosystem.lower()
            segments = [unquote(part) for part in coordinates.split("/")]
            if ecosystem in {"npm", "nuget", "pypi"}:
                segments = [part.lower() for part in segments]
            if ecosystem == "pypi":
                segments[-1] = re.sub(r"[-_.]+", "-", segments[-1])
            canonical = "pkg:" + ecosystem + "/" + "/".join(quote(part, safe="@._-~") for part in segments)
            if qualifiers:
                canonical += "?" + urlencode(sorted(parse_qsl(qualifiers, keep_blank_values=True)))
            if subpath:
                canonical += "#" + "/".join(quote(unquote(part), safe="._-~") for part in subpath.split("/"))
            return canonical
    return "coordinate:" + json.dumps([component_type.lower(), group.strip().lower(), name.strip().lower()], ensure_ascii=False, separators=(",", ":"))


def corrected_coordinate(purl: str, component_type: str, group: str, name: str) -> str:
    """Identity of a component whose name was corrected in the SBOM inspector."""
    coordinate = package_coordinate(purl, component_type, group, name)
    if coordinate.startswith("pkg:"):
        head, tail = re.match(r"([^?#]*/)[^/?#]*(.*)", coordinate).groups()
        coordinate = package_coordinate(head + quote(name.strip(), safe="") + tail)
    return coordinate


def ecosystem_of(coordinate: str) -> str:
    return coordinate[4:].split("/", 1)[0] if coordinate.startswith("pkg:") else "unidentified"


def backfill_library_coordinates(bind) -> None:
    """Fill identities for rows stored before the columns existed (one pass at startup)."""
    with Session(bind) as db:
        while rows := db.execute(select(RunComponent.id, RunComponent.purl, RunComponent.component_type,
                RunComponent.group_name, RunComponent.name).where(RunComponent.library_coordinate.is_(None)).limit(5000)).all():
            values = []
            for row in rows:
                coordinate = package_coordinate(row.purl or "", row.component_type or "library", row.group_name or "", row.name or "")
                values.append({"id": row.id, "library_coordinate": coordinate, "library_ecosystem": ecosystem_of(coordinate)})
            db.execute(update(RunComponent), values)
            db.commit()
        correction = RunComponentCorrection
        for item, purl, component_type, group in db.execute(select(correction, RunComponent.purl, RunComponent.component_type,
                RunComponent.group_name).join(RunComponent, and_(RunComponent.run_id == correction.run_id,
                RunComponent.identity_key == correction.identity_key)).where(correction.name.is_not(None), correction.library_coordinate.is_(None))):
            item.library_coordinate = corrected_coordinate(purl, component_type, group, item.name)
        db.commit()


def library_key(coordinate: str) -> str:
    return base64.urlsafe_b64encode(coordinate.encode()).decode().rstrip("=")


def _coordinate(key: str) -> str:
    try:
        value = base64.b64decode(key + "=" * (-len(key) % 4), altchars=b"-_", validate=True).decode()
        if not value.startswith(("pkg:", "coordinate:")) or len(value) > 4096:
            raise ValueError
        if value.startswith("coordinate:"):
            parts = json.loads(value[len("coordinate:"):])
            if not isinstance(parts, list) or len(parts) != 3 or not all(isinstance(part, str) for part in parts):
                raise ValueError
        return value
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(422, "라이브러리 식별자가 올바르지 않습니다") from exc


def _latest_runs(db: Session, principal, environment_id: str | None = None) -> set[str]:
    query = select(SbomRun.id, func.row_number().over(
        partition_by=(Release.service_id, Release.environment_id),
        order_by=(SbomRun.created_at.desc(), SbomRun.id.desc()),
    ).label("position")).join(Release).where(
        SbomRun.state == ProcessingState.COMPLETED, SbomRun.archived_at.is_(None),
        environment_scope(principal, Release.environment_id),
    )
    if environment_id:
        query = query.where(Release.environment_id == environment_id)
    ranked = query.subquery()
    return set(db.scalars(select(ranked.c.id).where(ranked.c.position == 1)))


def _latest_identity_corrections():
    """Newest rename/removal per service, environment and component identity."""
    correction = RunComponentCorrection
    ranked = select(Release.service_id, Release.environment_id, correction.identity_key, correction.name,
        correction.library_coordinate, correction.removed, SbomRun.created_at, func.row_number().over(
            partition_by=(Release.service_id, Release.environment_id, correction.identity_key),
            order_by=(SbomRun.created_at.desc(), SbomRun.id.desc())).label("position"),
    ).join(SbomRun, SbomRun.id == correction.run_id).join(Release, Release.id == SbomRun.release_id).where(
        or_(correction.name.is_not(None), correction.removed.is_(True))).subquery()
    return select(ranked).where(ranked.c.position == 1).subquery("inherited_correction")


# SBOM inspector corrections win: removed components drop out and corrected
# names/versions replace the original values, including the library identity.
# Earlier rounds of the same service/environment inherit the newest rename or
# removal unless they carry their own correction; versions stay per round and
# later rounds keep what their own SBOM says.
_INHERITED = _latest_identity_corrections()
_EFFECTIVE_COORDINATE = func.coalesce(RunComponentCorrection.library_coordinate, _INHERITED.c.library_coordinate, RunComponent.library_coordinate)
_EFFECTIVE_NAME = func.coalesce(RunComponentCorrection.name, _INHERITED.c.name, RunComponent.name)
_EFFECTIVE_VERSION = func.coalesce(RunComponentCorrection.version, RunComponent.version)


def _scoped(columns, principal, *, environment_id: str | None = None, q: str = "", version: str = ""):
    correction = RunComponentCorrection
    query = select(*columns).select_from(RunComponent).join(SbomRun, RunComponent.run_id == SbomRun.id).join(
        Release, SbomRun.release_id == Release.id).join(Service, Release.service_id == Service.id).join(
        Environment, Release.environment_id == Environment.id).outerjoin(correction, and_(
        correction.run_id == RunComponent.run_id, correction.identity_key == RunComponent.identity_key,
    )).outerjoin(_INHERITED, and_(_INHERITED.c.service_id == Release.service_id, _INHERITED.c.environment_id == Release.environment_id,
        _INHERITED.c.identity_key == RunComponent.identity_key, SbomRun.created_at < _INHERITED.c.created_at,
    )).where(environment_scope(principal, Release.environment_id), correction.removed.is_not(True),
        # A round's own correction row decides its removal state; otherwise the inherited one does.
        or_(correction.removed.is_not(None), _INHERITED.c.removed.is_not(True)))
    if environment_id:
        query = query.where(Release.environment_id == environment_id)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(or_(_EFFECTIVE_NAME.ilike(pattern, escape="\\"), _EFFECTIVE_COORDINATE.ilike(pattern, escape="\\"),
            # The original PURL still names the old package after a name correction.
            and_(correction.name.is_(None), _INHERITED.c.name.is_(None), or_(RunComponent.purl.ilike(pattern, escape="\\"),
                RunComponent.identity_key.ilike(pattern, escape="\\")))))
    if version:
        query = query.where(_EFFECTIVE_VERSION == version)
    return query


def _observation(row, current: set[str]) -> dict:
    return {
        "name": row["name"], "runId": row["run_id"], "at": iso(row["created_at"]), "roundNumber": row["round_number"],
        "service": {"id": row["service_id"], "name": row["service_name"]},
        "environment": {"id": row["environment_id"], "name": row["environment_name"]},
        "releaseVersion": row["release_version"], "libraryVersion": row["version"],
        "purl": row["purl"], "bomRef": row["bom_ref"], "state": row["state"].value,
        "current": row["run_id"] in current, "archived": row["archived_at"] is not None or row["state"] == ProcessingState.ARCHIVED,
        "identityStatus": row["identity_status"] if row["purl"].startswith("pkg:") else "review_required",
    }


@router.get("")
def list_libraries(
    q: str = Query("", max_length=200), environmentId: str | None = None,
    ecosystem: str = Query("", max_length=64), version: str = Query("", max_length=255),
    page: int = Query(1, ge=1), size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db), _=Depends(require_permission("runs.view")),
):
    current = _latest_runs(db, _, environmentId)
    filters = {"environment_id": environmentId, "q": q.strip(), "version": version.strip()}
    coordinate = _EFFECTIVE_COORDINATE.label("coordinate")
    # ponytail: one grouped row per library is fetched and paged in Python (thousands of rows);
    # move ORDER BY/LIMIT into SQL if the catalog reaches hundreds of thousands of libraries.
    libraries = db.execute(_scoped([coordinate, func.min(_EFFECTIVE_NAME).label("name"), func.min(RunComponent.library_ecosystem).label("ecosystem"),
        func.count().label("observations"), func.max(SbomRun.created_at).label("last_observed")], _, **filters)
        .group_by(_EFFECTIVE_COORDINATE)).all()
    ecosystems = sorted({row.ecosystem for row in libraries if row.ecosystem})
    if ecosystem:
        libraries = [row for row in libraries if row.ecosystem == ecosystem]
    libraries.sort(key=lambda row: (row.name.casefold(), row.coordinate))
    total, page_rows = len(libraries), libraries[(page - 1) * size:page * size]
    groups = {row.coordinate: {"versions": set(), "services": set(), "environments": {}, "currentServices": set(),
        "currentEnvironments": set(), "currentVersions": set()} for row in page_rows}
    if groups:
        detail = _scoped([coordinate, _EFFECTIVE_VERSION.label("version"), Release.service_id, Release.environment_id,
            Environment.name.label("environment_name"), SbomRun.id.label("run_id")], _, **filters).where(
            _EFFECTIVE_COORDINATE.in_(groups)).distinct()
        for row in db.execute(detail):
            item = groups[row.coordinate]
            item["versions"].add(row.version)
            item["services"].add(row.service_id)
            item["environments"][row.environment_id] = row.environment_name
            if row.run_id in current:
                item["currentServices"].add(row.service_id)
                item["currentEnvironments"].add(row.environment_id)
                item["currentVersions"].add(row.version)
    items = []
    for row in page_rows:
        item = groups[row.coordinate]
        items.append({"key": library_key(row.coordinate), "coordinate": row.coordinate, "name": row.name,
            "ecosystem": row.ecosystem, "versions": sorted(item["versions"]), "serviceCount": len(item["services"]), "services": None,
            "environments": [{"id": key, "name": value} for key, value in sorted(item["environments"].items())],
            "currentServiceCount": len(item["currentServices"]), "currentEnvironmentCount": len(item["currentEnvironments"]),
            "currentServices": None, "currentEnvironments": None, "currentVersions": sorted(item["currentVersions"]),
            "lastObservedAt": iso(row.last_observed) or "", "observationCount": row.observations})
    return {"items": items, "total": total, "page": page, "size": size,
        "basis": "latest_completed_sbom_per_service_environment",
        "filters": {"ecosystems": ecosystems, "environments": [{"id": value.id, "name": value.name} for value in db.scalars(select(Environment).order_by(Environment.sort_order, Environment.name))]}}


def _global_complete(compositions) -> bool:
    # A scoped composition cannot prove that an absent package was removed from
    # the whole service. Unspecified or incomplete inventories remain unknown.
    return isinstance(compositions, list) and any(isinstance(value, dict) and value.get("aggregate") == "complete"
        and not any(value.get(field) for field in ("assemblies", "dependencies", "vulnerabilities")) for value in compositions)


@router.get("/detail")
def library_detail(
    key: str = Query(min_length=1, max_length=6000), environmentId: str | None = None,
    page: int = Query(1, ge=1), size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db), _=Depends(require_permission("runs.view")),
):
    coordinate = _coordinate(key)
    current = _latest_runs(db, _, environmentId)
    name_hint = unquote(coordinate.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1]) if coordinate.startswith("pkg:") else json.loads(coordinate[len("coordinate:"):])[-1]
    correction = RunComponentCorrection
    rows = db.execute(_scoped([_EFFECTIVE_NAME.label("name"), RunComponent.purl, _EFFECTIVE_VERSION.label("version"),
        RunComponent.identity_status, RunComponent.bom_ref, SbomRun.id.label("run_id"), SbomRun.created_at, SbomRun.round_number,
        SbomRun.state, SbomRun.archived_at, Release.version.label("release_version"), Service.id.label("service_id"),
        Service.name.label("service_name"), Environment.id.label("environment_id"), Environment.name.label("environment_name"),
    ], _, environment_id=environmentId).where(or_(  # spelled out so the coordinate index serves uncorrected rows
        and_(correction.library_coordinate.is_(None), _INHERITED.c.library_coordinate.is_(None), RunComponent.library_coordinate == coordinate),
        correction.library_coordinate == coordinate,
        and_(correction.library_coordinate.is_(None), _INHERITED.c.library_coordinate == coordinate))).execution_options(yield_per=1000)).mappings()
    matches = [_observation(row, current) for row in rows]
    if not matches:
        raise HTTPException(404, "라이브러리 관측 기록을 찾을 수 없습니다")
    matches.sort(key=lambda item: (item["at"], item["runId"], item["libraryVersion"]), reverse=True)
    by_run: dict[str, set[str]] = defaultdict(set)
    names_by_run: dict[str, set[str]] = defaultdict(set)
    scopes: set[tuple[str, str]] = set()
    for item in matches:
        by_run[item["runId"]].add(item["libraryVersion"])
        names_by_run[item["runId"]].add(item["name"])
        scopes.add((item["service"]["id"], item["environment"]["id"]))
    run_query = select(SbomRun.id, SbomRun.created_at, SbomRun.state, SbomRun.archived_at,
        SbomRun.round_number, SbomRun.normalized_bom["compositions"].label("compositions"),
        Release.version.label("release_version"), Service.id.label("service_id"), Service.name.label("service_name"),
        Environment.id.label("environment_id"), Environment.name.label("environment_name"),
    ).select_from(SbomRun).join(Release, SbomRun.release_id == Release.id).join(Service, Release.service_id == Service.id).join(Environment, Release.environment_id == Environment.id).where(or_(*[and_(Release.service_id == service, Release.environment_id == env) for service, env in scopes]))
    previous: dict[tuple[str, str], dict] = {}
    seen: set[tuple[str, str]] = set()
    events = []
    for row in db.execute(run_query.order_by(SbomRun.created_at, SbomRun.id).execution_options(yield_per=1000)).mappings():
        scope = (row["service_id"], row["environment_id"])
        versions = sorted(by_run.get(row["id"], ()))
        reliable = row["state"] == ProcessingState.COMPLETED and row["archived_at"] is None
        prior = previous.get(scope)
        if versions:
            kind = "first_seen" if scope not in seen else "reappeared" if prior and not prior["versions"] else "version_changed" if prior and prior["versions"] != versions else "observed"
            seen.add(scope)
        elif reliable and _global_complete(row["compositions"]) and prior and prior["versions"]:
            kind = "removed"
        else:
            continue
        events.append({"kind": kind, "runId": row["id"], "at": iso(row["created_at"]),
            "service": {"id": scope[0], "name": row["service_name"]},
            "environment": {"id": scope[1], "name": row["environment_name"]},
            "releaseVersion": row["release_version"], "roundNumber": row["round_number"],
            "versions": versions, "previousVersions": prior["versions"] if prior else [],
            "previousRunId": prior["runId"] if prior else None, "reliable": reliable})
        if reliable:
            previous[scope] = {"versions": versions, "runId": row["id"]}
    events.reverse()
    related = []
    run_ids = list(by_run)
    related_truncated = len(run_ids) > RELATED_RUN_LIMIT
    related_limit_reached = False
    related_run_ids = run_ids[:RELATED_RUN_LIMIT]
    for offset in range(0, len(related_run_ids), 500):
        latest_analysis = select(AnalysisRevision.id, func.row_number().over(partition_by=AnalysisRevision.run_id, order_by=AnalysisRevision.sequence.desc()).label("position")).where(AnalysisRevision.run_id.in_(related_run_ids[offset:offset + 500]), AnalysisRevision.state == JobState.COMPLETED).subquery()
        reanalysis_pending = select(NativeReanalysisPending.run_id).where(NativeReanalysisPending.run_id == SbomRun.id).exists()
        query = select(AnalysisRevision.id, AnalysisRevision.run_id, AnalysisRevision.findings, AnalysisRevision.data_as_of,
            SbomRun.analysis_state, reanalysis_pending.label("reanalysis_pending"),
        ).select_from(AnalysisRevision).join(latest_analysis, latest_analysis.c.id == AnalysisRevision.id).join(SbomRun, SbomRun.id == AnalysisRevision.run_id).where(latest_analysis.c.position == 1)
        for analysis in db.execute(query.order_by(SbomRun.created_at.desc(), SbomRun.id.desc()).execution_options(yield_per=20)).mappings():
            analysis_current = analysis["analysis_state"] == JobState.COMPLETED and not analysis["reanalysis_pending"]
            component_names = {name_hint, coordinate, *names_by_run[analysis["run_id"]]}
            for finding in analysis["findings"] or []:
                if not isinstance(finding, dict):
                    continue
                artifact = finding.get("artifact") if isinstance(finding.get("artifact"), dict) else {}
                component = str(finding.get("component") or artifact.get("name") or "")
                purl = str(finding.get("purl") or artifact.get("purl") or (component if component.startswith("pkg:") else ""))
                # Prefer PURL evidence. A bare same-name match is marked for review.
                exact = bool(purl and package_coordinate(purl) == coordinate)
                if exact or (not purl and component in component_names):
                    if len(related) >= RELATED_RECORD_LIMIT:
                        related_limit_reached = related_truncated = True
                        break
                    related.append({"id": str(finding.get("canonicalId") or finding.get("id") or "unknown"),
                        "severity": str(finding.get("severity") or "unknown"), "runId": analysis["run_id"],
                        "analysisId": analysis["id"], "dataAsOf": analysis["data_as_of"],
                        "matchBasis": "purl" if exact else "name_review_required", "current": analysis["run_id"] in current and analysis_current,
                        "analysisCurrent": analysis_current, "evaluationState": "completed" if analysis_current else "reanalysis_required"})
            if related_limit_reached:
                break
        if related_limit_reached:
            break
    return {"key": key, "coordinate": coordinate, "name": matches[0]["name"],
        "ecosystem": ecosystem_of(coordinate), "observations": [item for item in matches if item["current"]],
        "observationsTotal": len(matches), "historicalObservations": matches[(page - 1) * size:page * size],
        "history": {"items": events[(page - 1) * size:page * size], "total": len(events), "page": page, "size": size},
        "vulnerabilities": related, "vulnerabilitiesTruncated": related_truncated,
        "vulnerabilityCoverage": {"runLimit": RELATED_RUN_LIMIT, "recordLimit": RELATED_RECORD_LIMIT, "matchingRuns": len(run_ids), "runsInScope": len(related_run_ids)},
        "basis": "latest_completed_sbom_per_service_environment",
        "notice": "최신 완료 SBOM 관측 기준입니다. 미수집·불완전 SBOM의 부재를 제거로 판단하지 않습니다."}
