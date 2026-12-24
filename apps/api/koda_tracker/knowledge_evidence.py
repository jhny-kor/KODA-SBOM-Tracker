"""What each source says about one vulnerability, read from the active knowledge release.

The queries, the verdict and its wording live in ``knowledge_query.py``, the file that the lookup command of the
koda-vuln-data repository also uses, so that the command and this screen cannot tell different stories.  This
module only arranges the result for the screen.  Nothing here changes a finding or a count.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from contextlib import closing
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy import select

from . import knowledge_query as kq
from . import knowledge_versions as versions
from .config import Settings, get_settings
from .cve_catalog_api import _http_url, _reader
from .db import get_db
from .knowledge_updates import open_build
from .models import AnalysisRevision, JobState, SbomRun
from .security import require_permission
from .vulnerability import project_cve_findings

router = APIRouter(prefix="/api/v1", tags=["vulnerability-evidence"])
logger = logging.getLogger(__name__)
STATEMENTS = {"product_status": "status", "fixed_in": "fixed", "informational": "informational"}
SYFT = ("syft", "koda-sbom")  # koda-sbom is built on Syft and writes its PURLs the same way


def printable(value):
    """Source text as the command shows it: a character that cannot be printed, such as a text direction mark, becomes visible."""
    if isinstance(value, str):
        return kq.safe(value)
    if isinstance(value, dict):
        return {key: printable(item) for key, item in value.items()}
    return [printable(item) for item in value] if isinstance(value, list) else value


def _link(url: str) -> str | None:
    """The address if the screen may offer it for clicking."""
    return _http_url(url) if url.isprintable() else None


def _origin(claim: dict) -> dict:
    """Where a statement comes from, and by which rule it was read."""
    rule = claim["derivation"].removeprefix("parsed:")
    return {"record": claim["record_id"], "place": " ".join(claim["locator"]), "rule": None if rule == "verbatim" else rule}


def _whose(build: kq.Build, claim: dict, own: str) -> str:
    """Which vulnerability a statement is about, where that is not plain from what was looked up.  A notice can cover many."""
    return kq.owner(build, claim, own) if own.startswith("adv:") else kq.unassigned(build, claim)


def _statement(build: kq.Build, claim: dict, target, same_name: set, own: str) -> dict:
    kind, kisa = STATEMENTS[claim["predicate"]], claim["asserter"] == "kisa"
    text = {"status": kq.range_text, "informational": lambda value: value["type"], "fixed": lambda _: kq.fixed_text(claim)}[kind](claim["value"])
    full = kq.range_text(claim["value"], None) if kind == "status" else text
    return {**_origin(claim), "kind": kind, "text": text, "full": full if full != text else None,
            "product": None if kisa and kind == "fixed" else kq.product_label(claim),  # the KISA text names it already
            "mark": (("" if kind == "fixed" else kq.mark(claim)) + _whose(build, claim, own)).strip(" ,"),
            "gone": claim["state"] in kq.GONE, "own": bool(target) and claim["object"] == target.product, "sameName": claim["n"] in same_name}


def _statements(build: kq.Build, claims: list[dict], target, same_name: set, own: str) -> list[dict]:
    """The product statements by who made them, those about this component first and withdrawn ones last."""
    groups: dict = {}
    for claim in claims:
        if claim["predicate"] in STATEMENTS and claim["via"] != "mentions":
            groups.setdefault((claim["asserter"], claim["record_id"].partition(":")[0]), []).append(_statement(build, claim, target, same_name, own))
    return [{"who": kq.who(asserter), "source": source, "kisa": asserter == "kisa",
             "rows": sorted(rows, key=lambda row: (row["gone"], not row["own"], not row["sameName"]))} for (asserter, source), rows in groups.items()]


def _severity(claims: list[dict]) -> str | None:
    """One line: CNA before ADP before NVD, and there the highest score of the newest CVSS version."""
    scored = [claim for claim in claims if claim["value"]["kind"] == "cvss" and claim["value"].get("baseScore") and claim["state"] == "active"]
    for asserter in ("cna:", "adp:", "nist-nvd"):
        if found := [claim for claim in scored if claim["asserter"].startswith(asserter)]:
            return kq.assessment_text(max(found, key=lambda claim: (claim["value"]["version"], float(claim["value"]["baseScore"]))))
    return None


def notice_rows(found: dict) -> list[dict]:
    """KISA notices, newest first."""
    return [{"id": number, "posted": notice["posted"], "title": notice["title"], "url": notice["url"], "href": _link(notice["url"]),
             "notes": kq.notice_notes(notice)} for number, notice in kq.newest(found)]


def _notices(claims: list[dict]) -> list[dict]:
    """The KISA notices, each with the versions that it does not assign to any one CVE."""
    rows = []
    # The command only counts those versions, here they are listed.
    for row in notice_rows({number: notice | {"affected": 0, "fixed": 0} for number, notice in kq.notices(claims).items()}):
        loose = [claim for claim in claims if claim["via"] == "mentions" and claim["subject"] == f"adv:{row['id']}" and claim["predicate"] in STATEMENTS]
        rows.append({**row,
                     "versions": list(dict.fromkeys(f"해결 버전 {kq.fixed_text(claim)}" if claim["predicate"] == "fixed_in" else
                                                    f"{kq.product_label(claim)}: {kq.range_text(claim['value'])} (KISA){kq.mark(claim)}" for claim in loose))})
    return rows


def _links(claims: list[dict]) -> list[dict]:
    """One row for each address, with everyone who gave it and the kind they gave it as."""
    rows: dict = {}
    for claim in claims:
        url, notes = claim["value"]["url"], kq.link_notes(claim)
        row = rows.setdefault(url, {"url": url, "href": _link(url), "said": [], "kinds": [], "notes": []})
        row["said"].append(f"{kq.who(claim['asserter'])} ({', '.join(claim['value'].get('tags', [])) or '종류 표시 없음'}){kq.mark(claim)}")
        row["kinds"] = sorted({*row["kinds"], *kq.link_kinds(claim)})
        row["notes"] = list(dict.fromkeys([*row["notes"], *notes]))
        if "URL Repurposed" in claim["value"].get("tags", []):
            row["href"] = None  # somebody else owns the address now
    return [{**row, "said": list(dict.fromkeys(row["said"]))} for row in rows.values()]


def target_notes(build: kq.Build, target) -> list[str]:
    """What the reader must know about how the component was looked up, whatever the vulnerability."""
    notes = [target.note] if target.note else []
    if not target.version:
        notes.append("버전이 없어 판정하지 않고 원문 범위만 표시")
    elif not build.same_comparator:
        notes.append("비교기가 빌드와 달라 판정하지 않고 원문 범위만 표시")
    return notes


def verdict(build: kq.Build, judged: dict) -> dict:
    """What ``kq.judge`` found about one component, in words."""
    notes = []
    if judged["only_if"]:
        notes.append("구성요소가 그 저장소의 것인지는 확인하지 못함")
    notes += [kq.condition_text(unit) for unit in judged["units"] if unit["conditional"]]
    notes += [f"권고 {advisory}가 취약점 {count}개를 함께 다룸" for advisory, count in judged["shared"].items() if count > 1]
    named = sorted(judged["same_name"], key=kq.rank)
    return {"result": judged["result"], "headline": kq.headline(judged), "unused": len(judged["unused"]), "unusedBy": list(dict.fromkeys(kq.who(asserter) for asserter, _ in judged["unused"])), "notes": notes,
            "sameName": [list(dict.fromkeys(kq.same_name_text(build, claim) for claim in named if (claim["asserter"] == "kisa") == kisa)) for kisa in (True, False)],
            "fixed": list(dict.fromkeys(kq.fixed_text(claim) for claim in judged["fixed"]))}


def _judged(build: kq.Build, ident: str, claims: list[dict], issues: list[dict], target) -> tuple[dict, set]:
    judged = kq.judge(build, ident, claims, issues, target, evaluate=bool(target.version) and build.same_comparator)
    found = verdict(build, judged)
    return (found | {"product": target.product.removeprefix("purl:"), "version": target.version, "notes": target_notes(build, target) + found["notes"]},
            {claim["n"] for claim in judged["same_name"]})


def _build_info(build: kq.Build) -> dict:
    return {"id": build.manifest["build_id"], "builtAt": build.manifest["built_at"], "ageDays": build.age.days, "old": build.old, "stale": build.stale,
            "clockBehind": build.age < timedelta(0)}


def read_build(settings: Settings, answer) -> dict:
    """``answer(build)`` for the active release, or the state that says why there is no answer."""
    try:
        build = open_build(settings)
        if build is None:
            return {"state": "empty"}
        with closing(build):
            return {"build": _build_info(build), **answer(build)}
    except (OSError, ValueError, sqlite3.Error, kq.Refused):  # an administrator sees the reason on the data screen
        logger.exception("Knowledge data cannot be read")
        return {"state": "unavailable"}


def evidence(settings: Settings, identifiers: list[str], target=None) -> dict:
    """The evidence for the first of these IDs that the knowledge has.  ``target``: the component to judge, if there is one.

    The answer tells which ID was asked for and which one it is about, and the screen says so when they differ."""
    return read_build(settings, lambda build: printable(_evidence(build, identifiers, target)))


def _covered(claims, own: str) -> list[str]:
    """The CVEs of the advisory that was looked up.  A notice without any stands for vulnerabilities without a number."""
    return list(dict.fromkeys(claim["object"].partition(":")[2] for claim in claims
                              if claim["subject"] == own and own.startswith("adv:") and not claim["object"].startswith("vuln:KISA-")))


def _evidence(build: kq.Build, identifiers: list[str], target) -> dict:
    found = {"found": False}
    for identifier in identifiers:
        if (found := kq.by_id(build, kq.standard_id(identifier)))["found"]:
            break
    asked = kq.standard_id(identifiers[0])
    result = {"state": "found" if found["found"] else "missing", "asked": asked, "id": found["id"] if found["found"] else asked}
    if not found["found"]:
        return result
    ident, issues = found["id"], found["issues"]
    claims = sorted(found["claims"], key=kq.rank)
    by: dict[str, list] = {}
    for claim in claims:
        by.setdefault(claim["predicate"], []).append(claim)
    own = found["entity"]
    judged, same_name = _judged(build, ident, claims, issues, target) if target else (None, set())
    fixes = [claim for claim in by.get("fixed_in", ()) if claim["via"] != "mentions"]
    known = {source["id"]: source for source in build.manifest["sources"]}
    used = {claim["record_id"].partition(":")[0] for claim in claims}
    weaknesses: dict = {}
    for claim in by.get("hasWeakness", ()):
        weaknesses.setdefault(claim["object"].partition(":")[2], []).append(kq.who(claim["asserter"]) + kq.mark(claim))
    strange = [claim for claim in claims if claim["predicate"] not in kq.KNOWN]
    return {
        **result,
        "title": found["label"] or next((claim["value"]["title"] for claim in by.get("hasNotice", ()) if claim["subject"] == own), None),
        "otherIds": [other for other in found["ids"] if other != ident],
        "quarantined": any(issue["kind"] == "quarantined" and issue["subject"] == own for issue in issues),
        "withdrawn": [kq.withdrawn_text(claim) for claim in by.get("withdrawn", ())],
        "replacedBy": [f"{claim['object'].partition(':')[2]} ({kq.who(claim['asserter'])})" for claim in by.get("replacedBy", ())],
        "tags": [f"{claim['value']['tag']} ({kq.who(claim['asserter'])})" for claim in by.get("hasTag", ())],
        "kind": found["entity_kind"],
        "covers": {how: _covered(by.get(how, ()), own) for how in ("describes", "mentions")},
        "attackPatterns": list(dict.fromkeys(claim["object"].partition(":")[2] for claim in by.get("hasAttackPattern", ()))),
        "verdict": judged,
        "otherFixed": sum(claim["asserter"] != "kisa" and claim["state"] == "active" and not (target and claim["object"] == target.product) for claim in fixes),
        "kisaFixed": list(dict.fromkeys(kq.fixed_text(claim) + kq.owner(build, claim, own) for claim in fixes if claim["asserter"] == "kisa")),
        "notices": _notices(claims),
        "severity": _severity(by.get("hasAssessment", [])),
        "assessments": [{**_origin(claim), "kind": claim["value"]["kind"], "text": kq.assessment_text(claim)} for claim in by.get("hasAssessment", ())],
        "weaknesses": [f"{number} ({', '.join(dict.fromkeys(names))})" for number, names in weaknesses.items()],
        "statements": _statements(build, claims, target, same_name, own),
        "links": _links(by.get("hasReference", [])),
        "issues": [*kq.issue_lines(issues, own.partition(":")[2]), *([kq.strange_text(strange)] if strange else [])],
        "sources": [{"id": row["id"], "publisher": row["publisher"], "license": row["license"], "dataDate": known[row["id"]]["data_date"], "stale": row["id"] in build.stale}
                    for row in build.run("SELECT id, publisher, license FROM source ORDER BY id") if row["id"] in used and row["id"] in known],
    }


def _made_by_syft(db, run_id: str) -> bool:
    """Whether Syft made this SBOM.  Only then does a Debian or Alpine PURL without ``upstream`` name the source package."""
    metadata = SbomRun.normalized_bom["metadata"]
    tools = db.scalar(select(metadata["tools"]).where(SbomRun.id == run_id))
    properties = db.scalar(select(metadata["properties"]).where(SbomRun.id == run_id))
    try:
        if tools:
            rows = tools.get("components") if isinstance(tools, dict) else tools
            return any(isinstance(row, dict) and row.get("name") in SYFT for row in rows or ())
        # An SPDX document keeps its creators in a property (spdx.py).
        for row in properties or ():
            if isinstance(row, dict) and row.get("name") == "koda:spdx:document":
                creators = json.loads(row["value"])["creationInfo"]["creators"]
                return any(str(creator).startswith(tuple(f"Tool: {name}" for name in SYFT)) for creator in creators)
    except (KeyError, RecursionError, TypeError, ValueError):  # whatever somebody uploaded, kept as it came
        pass
    return False


def _component(db, run_id: str, finding: dict):
    """The component of a finding as the knowledge names it, or None without a usable PURL."""
    purl = next((value for value in (finding.get("purl"), finding.get("componentPurl"), finding.get("component"))
                 if isinstance(value, str) and value.startswith("pkg:")), "")
    parts = versions.split_purl(purl)
    if not parts:
        return None
    distribution = parts[0] in ("deb", "apk") and not parts[4].get("upstream")
    return versions.component(purl, syft=not distribution or _made_by_syft(db, run_id))


def no_store(content: dict) -> JSONResponse:
    return JSONResponse(content, headers={"Cache-Control": "no-store"})


@router.get("/vulnerability-evidence/{identifier}")
def vulnerability_evidence(identifier: str, purl: str | None = Query(None, max_length=1024), db=Depends(get_db), _=Depends(_reader)):
    """By any number the knowledge has: a CVE, an advisory, a KISA notice.  ``purl``: the component to judge, as the search was asked for it."""
    if not re.fullmatch(r"[A-Za-z]+(-[A-Za-z0-9]+)+", identifier) or len(identifier) > 64:
        raise HTTPException(422, "올바른 취약점이나 공지 번호를 입력하세요")
    target = versions.component(purl) if purl else None
    if purl and not target:
        raise HTTPException(422, "PURL 문법에 맞지 않습니다")
    db.rollback()  # gives the connection back: hashing a new release can take long, and every waiting request would hold one
    return no_store(evidence(get_settings(), [identifier], target))


@router.get("/sbom-runs/{run_id}/findings/{finding_index}/evidence")
def finding_evidence(run_id: str, finding_index: int, analysis_id: str = Query(alias="analysisId", min_length=1, max_length=36),
                     db=Depends(get_db), _=Depends(require_permission("runs.view"))):
    analysis = db.scalar(select(AnalysisRevision).where(AnalysisRevision.id == analysis_id, AnalysisRevision.run_id == run_id,
                                                        AnalysisRevision.state == JobState.COMPLETED))
    findings = project_cve_findings(analysis.findings) if analysis else []
    if not 0 <= finding_index < len(findings):
        raise HTTPException(404, "완료된 분석에서 취약점 결과를 찾을 수 없습니다")
    finding = findings[finding_index]
    if finding.get("sourceKind") == "private_vulnerability":
        raise HTTPException(422, "사내 취약점은 지식 자료에 없습니다")
    target = _component(db, run_id, finding)
    db.rollback()  # as above
    aliases = finding.get("aliases")
    # Another CVE among the aliases is another vulnerability, not another name of this one.
    identifiers = [finding["canonicalId"], *(value for value in (aliases if isinstance(aliases, list) else [])
                                             if isinstance(value, str) and not value.upper().startswith("CVE-"))]
    return no_store({**evidence(get_settings(), identifiers, target), "component": bool(target)})
