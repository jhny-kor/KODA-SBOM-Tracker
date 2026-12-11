"""Compare imported candidate declarations with a registered SBOM snapshot."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import operator
import re
import tarfile

from sqlalchemy import select
from sqlalchemy.orm import load_only

from .compatibility_bundle import maven_declaration
from .compatibility_data import CompatibilityBundle, _oracle_scope, matching_reference_groups, matching_references
from .compatibility_sources import FILE_LIMITS, canonical_python_name
from .java_impact import JavaDeployment
from .models import RunComponent
from .upgrade_batches import _coordinate, _native_observed_version, _package_versions
from .upgrade_native_versions import rpm_version_key

UNKNOWN = "insufficient"
CONFLICT = "conflict"
MATCH = "conditions_met"
_OPERATORS = {"=": operator.eq, "==": operator.eq, "!=": operator.ne, ">": operator.gt,
              "<": operator.lt, ">=": operator.ge, "<=": operator.le}
_VERSION = r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,11}"
_PYTHON_REQUIREMENT = re.compile(r"([A-Za-z0-9][A-Za-z0-9_.-]{0,127})(?=\s|[([@<>=!~;]|$)\s*(.*)")


def _check(status, detail):
    return {"status": status, "detail": detail}


def _numeric_version(value):
    if not re.fullmatch(_VERSION, value):
        return None
    parts = tuple(map(int, value.split(".")))
    return parts + (0,) * (12 - len(parts))


def finding_versions(finding):
    versions = finding.get("fixedIn")
    normalized = (str(item).strip() for item in (versions if isinstance(versions, list) else [versions]) if item)
    return tuple(dict.fromkeys(version for version in normalized if 0 < len(version) <= 255 and version not in {"-", "None"}))


def _finding_identity(finding):
    component = str(finding.get("component") or finding.get("componentName") or "")
    purl = str(finding.get("purl") or finding.get("componentPurl") or component)
    observed = str(finding.get("version") or finding.get("installedVersion") or "")
    ref = str(finding.get("bomRef") or "")
    return component, purl, observed, ref


def _lookup_key(identity):
    component, purl, observed, ref = identity
    if ref:
        return ("ref", ref)
    if purl.startswith("pkg:"):
        return ("purl", purl)
    if component and observed:
        return ("name", component, observed)
    return None


def _verified_component(rows, identity):
    if len(rows) != 1:
        return None
    _, purl, observed, _ = identity
    row = rows[0]
    if purl.startswith("pkg:") and purl != row.purl:
        return None
    if observed and observed not in {row.version, _native_observed_version(row.purl, row.version)}:
        return None
    return row


def _find_component(db, run_id, finding):
    identity = _finding_identity(finding)
    key = _lookup_key(identity)
    if key is None:
        return None
    kind, value, *version = key
    query = select(RunComponent).where(RunComponent.run_id == run_id)
    if kind == "ref":
        query = query.where(RunComponent.bom_ref == value)
    elif kind == "purl":
        query = query.where(RunComponent.purl == value)
    else:
        query = query.where(RunComponent.name == value, RunComponent.version == version[0])
    return _verified_component(list(db.scalars(query.limit(2))), identity)


def _lookup_components(db, run_id, keys):
    matches = defaultdict(list)
    if keys:
        query = select(RunComponent).where(RunComponent.run_id == run_id).options(load_only(
            RunComponent.id, RunComponent.name, RunComponent.version, RunComponent.bom_ref, RunComponent.purl,
        )).execution_options(yield_per=1000)
        for row in db.scalars(query):
            for key in (("ref", row.bom_ref), ("purl", row.purl), ("name", row.name, row.version)):
                if key in keys and len(matches[key]) < 2:
                    matches[key].append(row)
    return matches


def _maven_declaration(db, reference):
    evidence = reference["evidence"]
    if all("optional" in dependency and "classifier" in dependency for dependency in evidence["dependencies"]):
        return evidence
    # Older imports retained the verified POM before these fields were projected.
    source = next(file for file in reference["files"] if file["kind"] == "pom")
    archive = db.scalar(select(CompatibilityBundle.archive).where(CompatibilityBundle.id == reference["bundleId"]))
    if not archive:
        return None
    try:
        with tarfile.open(fileobj=BytesIO(archive), mode="r|gz") as bundle:
            for member in bundle:
                if member.name != source["path"]:
                    continue
                if not member.isfile() or member.size != source["size"] or member.size > FILE_LIMITS["pom"]:
                    return None
                pom = bundle.extractfile(member).read()
                if sha256(pom).hexdigest() == source["sha256"]:
                    return maven_declaration(reference["package"], reference["version"], pom)
                return None
    except (tarfile.TarError, ValueError, OSError):
        return None
    return None


def _maven_constraint(declared, installed):
    actual = _numeric_version(installed)
    if actual is None:
        return UNKNOWN
    if (expected := _numeric_version(declared)) is not None:
        # A plain version is a Maven mediation preference, not a hard range.
        return MATCH if actual == expected else UNKNOWN
    exact = re.fullmatch(rf"\[({_VERSION})\]", declared)
    if exact:
        return MATCH if actual == _numeric_version(exact[1]) else CONFLICT
    interval = re.fullmatch(rf"(\[|\()\s*({_VERSION})?\s*,\s*({_VERSION})?\s*(\]|\))", declared)
    if not interval or not (interval[2] or interval[3]):
        return UNKNOWN
    lower = _numeric_version(interval[2]) if interval[2] else None
    upper = _numeric_version(interval[3]) if interval[3] else None
    below = lower is not None and (actual < lower or actual == lower and interval[1] == "(")
    above = upper is not None and (actual > upper or actual == upper and interval[4] == ")")
    return CONFLICT if below or above else MATCH


def _maven_checks(evidence, inventory, target, candidate, deployments):
    if evidence is None:
        return [_check(UNKNOWN, "반입한 POM에서 의존성 원본 선언을 읽을 수 없습니다.")]
    checks = []
    compiler = evidence["compiler"]
    minimum = compiler.get("maven.compiler.release") or compiler.get("maven.compiler.target")
    if minimum:
        java = re.fullmatch(r"(?:1\.)?([1-9][0-9]?)", minimum)
        if java and deployments:
            for name, major in deployments:
                checks.append(_check(CONFLICT if major < int(java[1]) else MATCH,
                                     f"{name} · 현재 Java {major} · 후보 POM 타깃 Java {java[1]}"))
        else:
            checks.append(_check(UNKNOWN, f"후보 POM 타깃 Java {minimum} · 대조할 배포 Java 버전 또는 해석 가능한 선언이 없습니다."))
    elif compiler:
        checks.append(_check(UNKNOWN, "POM에 컴파일러 속성은 있으나 런타임 적용 대상을 확인할 수 없습니다."))
    if evidence["parent"] or evidence["hasProfiles"] or evidence["managedDependencyCount"]:
        checks.append(_check(UNKNOWN, "상위 POM·프로필·관리 의존성 적용 결과는 확인되지 않았습니다."))
    if evidence["dependencyCount"] != len(evidence["dependencies"]):
        checks.append(_check(UNKNOWN, "POM에 추가 의존성 선언이 있어 전체를 대조하지 못했습니다."))
    for dependency in evidence["dependencies"]:
        scope = dependency["scope"] or "compile"
        optional = dependency["optional"]
        if scope == "test" or optional == "true":
            continue
        name = dependency["package"]
        coordinate = "pkg:maven/" + name.replace(":", "/", 1)
        declaration = dependency["version"] or "버전 미지정"
        observed = {candidate} if coordinate == target else inventory.get(coordinate, set())
        status = UNKNOWN
        if (len(observed) == 1 and scope in {"compile", "runtime"} and optional in {None, "false"}
                and not dependency["classifier"] and not dependency["hasExclusions"]
                and dependency["type"] in {None, "jar"}):
            status = _maven_constraint(declaration, next(iter(observed)))
        checks.append(_check(status, f"{name} · 후보 요구 {declaration} · 현재 {', '.join(sorted(observed)) or 'SBOM에서 확인 안 됨'}"))
    return checks


def _python_checks(evidence, inventory, target, candidate):
    if "py3-none-any" not in evidence["tags"] or evidence.get("yanked"):
        return [_check(UNKNOWN, "배포 환경과 일치하는 wheel인지 확인할 수 없습니다.")]
    checks = []
    if constraint := evidence["requiresPython"]:
        checks.append(_check(UNKNOWN, f"Python {constraint} 요구 · 현재 실행 환경의 Python 버전이 확인되지 않았습니다."))
    if evidence["requiresDistCount"] != len(evidence["requiresDist"]):
        checks.append(_check(UNKNOWN, "wheel에 추가 의존성 선언이 있어 전체를 대조하지 못했습니다."))
    for requirement in evidence["requiresDist"]:
        match = _PYTHON_REQUIREMENT.fullmatch(requirement.strip())
        if not match:
            checks.append(_check(UNKNOWN, requirement))
            continue
        coordinate = "pkg:pypi/" + canonical_python_name(match[1])
        observed = {candidate} if coordinate == target else inventory.get(coordinate, set())
        status = UNKNOWN
        if len(observed) == 1:
            actual = next(iter(observed))
            if not match[2]:
                status = MATCH
            elif (value := _numeric_version(actual)) is not None:
                constraint = match[2].strip()
                if constraint.startswith("(") and constraint.endswith(")"):
                    constraint = constraint[1:-1]
                clauses = [re.fullmatch(rf"(==|!=|>=|<=|>|<)\s*({_VERSION})", part.strip())
                           for part in constraint.split(",")]
                if all(clauses):
                    status = MATCH if all(_OPERATORS[part[1]](value, _numeric_version(part[2])) for part in clauses) else CONFLICT
        checks.append(_check(status, f"후보 요구 {requirement} · 현재 {', '.join(sorted(observed)) or 'SBOM에서 확인 안 됨'}"))
    return checks


def _rpm_checks(evidence, inventory, target, candidate):
    checks = []
    _, arch, distro = _oracle_scope(target)
    packages = {}
    for coordinate, versions in inventory.items():
        scope = _oracle_scope(coordinate) if coordinate.startswith("pkg:rpm/") else None
        if scope and distro[0] and scope[1:] == (arch, distro):
            packages.setdefault(scope[0], set()).update({candidate} if coordinate == target else versions)
    if evidence["requiresCount"] != len(evidence["requires"]):
        checks.append(_check(UNKNOWN, "RPM에 추가 요구 선언이 있어 전체를 대조하지 못했습니다."))
    for requirement in evidence["requires"]:
        name = requirement["name"]
        observed = packages.get(name, set())
        declared = requirement.get("version", "")
        relation = requirement.get("operator", "")
        status = UNKNOWN
        if len(observed) == 1:
            actual = rpm_version_key(next(iter(observed)))
            expected = rpm_version_key(declared) if declared else None
            if not declared or (actual is not None and expected is not None and relation in _OPERATORS
                                and _OPERATORS[relation](actual, expected)):
                status = MATCH
        checks.append(_check(status, f"후보 요구 {name} {relation} {declared}".rstrip()
                             + f" · 현재 {', '.join(sorted(observed)) or '제공 항목 확인 안 됨'}"))
    return checks


def _target(component):
    if component is None:
        return None
    ecosystem = {"pkg:maven/": "maven", "pkg:pypi/": "python", "pkg:rpm/": "elf"}.get(
        component.purl.split("/", 1)[0] + "/")
    coordinate = _coordinate(ecosystem, component.purl) if ecosystem else ""
    if not coordinate or (ecosystem == "elf" and not _oracle_scope(coordinate)):
        return None
    return ecosystem, coordinate


class _UpgradeReview:
    """Reuse the SBOM inventories and deployment baselines within a review request."""

    def __init__(self, db, run_id):
        self.db = db
        self.run_id = run_id
        self.inventories = {}
        self.deployments = None

    def check(self, finding, candidate, component, target, references):
        name, _, version, _ = _finding_identity(finding)
        result = {"status": UNKNOWN, "candidateVersion": candidate, "component": name or None,
                  "installedVersion": version or None, "references": []}
        if component is None:
            return {**result, "message": "현재 SBOM에서 발견 결과에 해당하는 구성요소를 하나로 확인할 수 없습니다."}
        result.update(component=component.purl or component.name, installedVersion=component.version)
        if not target:
            return {**result, "message": "반입 자료와 대조할 Maven·PyPI·Oracle Linux RPM 패키지 식별자가 없습니다."}
        if not references:
            return {**result, "message": "이 패키지·제안 버전과 일치하는 반입 자료가 없습니다."}
        ecosystem, coordinate = target
        if ecosystem not in self.inventories:
            self.inventories[ecosystem] = _package_versions(self.db, [self.run_id], ecosystem, check_purl_version=True)[self.run_id]
        inventory = self.inventories[ecosystem]
        if ecosystem == "maven" and self.deployments is None:
            self.deployments = list(self.db.execute(select(JavaDeployment.target, JavaDeployment.java_major).where(
                JavaDeployment.run_id == self.run_id).order_by(JavaDeployment.target)))
        statuses = set()
        for reference in references:
            if ecosystem == "maven":
                checks = _maven_checks(_maven_declaration(self.db, reference), inventory, coordinate, candidate, self.deployments)
            elif ecosystem == "python":
                checks = _python_checks(reference["evidence"], inventory, coordinate, candidate)
            else:
                checks = _rpm_checks(reference["evidence"], inventory, coordinate, candidate)
            if not checks:
                checks = [_check(UNKNOWN, "반입 자료에 현재 SBOM과 대조할 요구사항이 없습니다.")]
            status = CONFLICT if any(item["status"] == CONFLICT for item in checks) else (
                MATCH if all(item["status"] == MATCH for item in checks) else UNKNOWN)
            statuses.add(status)
            result["references"].append({**{key: reference[key] for key in (
                "bundleId", "authority", "files", "collectedAt", "package", "version")}, "status": status, "checks": checks})
        if len(statuses) == 1:
            result["status"] = statuses.pop()
        else:
            result["message"] = "반입 자료별 판정이 달라 적용할 배포 자료를 확인해야 합니다."
        return result


def check_upgrade_candidate(db, run_id, finding, candidate):
    component = _find_component(db, run_id, finding)
    target = _target(component)
    references = matching_references(db, *target, {candidate}).get(candidate, []) if target else []
    return _UpgradeReview(db, run_id).check(finding, candidate, component, target, references)


def summarize_upgrade_candidates(db, run_id, findings):
    """Review the complete revision and group shared package/version recommendations."""
    candidates = [(index, finding, versions, _finding_identity(finding))
                  for index, finding in enumerate(findings) if (versions := finding_versions(finding))]
    by_key = _lookup_components(db, run_id, {_lookup_key(identity) for _, _, _, identity in candidates} - {None})
    targets = defaultdict(set)
    groups = {}
    for index, finding, versions, identity in candidates:
        component = _verified_component(by_key.get(_lookup_key(identity), ()), identity)
        target = _target(component)
        identifier = str(finding.get("canonicalId") or finding.get("id") or "")
        key = ("component", component.id) if component is not None else ("unresolved", identity, identifier)
        if target:
            targets[target].update(versions)
        for version in versions:
            group = groups.setdefault((key, version), (index, finding, component, target, set()))
            if identifier:
                group[-1].add(identifier)
    reference_groups = matching_reference_groups(db, targets) if targets else {}
    review = _UpgradeReview(db, run_id)
    results = []
    order = {CONFLICT: 0, UNKNOWN: 1, MATCH: 2}
    for (_, version), (index, finding, component, target, identifiers) in groups.items():
        result = review.check(finding, version, component, target, reference_groups.get(target, {}).get(version, []))
        references = result.pop("references")
        checks = [check for reference in references for check in reference["checks"]]
        reasons = list(dict.fromkeys(check["detail"] for check in sorted(checks, key=lambda check: order[check["status"]])))
        results.append({**result, "findingIndex": index, "vulnerabilityIds": sorted(identifiers), "reasons": reasons[:2]})
    return sorted(results, key=lambda row: (order[row["status"]], row["component"] or "", row["candidateVersion"]))
