"""Import, activation and rollback of signed knowledge packages.

A package is the 7z that ``knowledge_package.py`` in the koda-vuln-data repository makes.  Knowledge explains
findings and never decides detection, so it shares no release, pointer or lease with the unified data:

    releases-knowledge/<random name>/   the files of one package, never changed after import
    .knowledge.json                     the active release, the one before it, and the highest sequence so far

The data updater process is the only writer.  Replacing ``.knowledge.json`` is the whole activation, so any
earlier failure leaves the active release as it was.  A reader needs no lease: a release that was active
stays on disk until the second activation after it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

from .archive_formats import archive_kind
from .config import Settings
from .data_updates import (DataUpdateError, Limits, _expanded_size, _extract, _file_identity, _publish_permissions,
                           _replace_json, _root, _sha256)
from .knowledge_query import Build

KEYS = Path(__file__).with_name("knowledge_keys")  # changes only with a Tracker update
KEY_ID = r"[a-z0-9][a-z0-9-]{0,31}"
KEY_FILE = re.compile(rf"koda-knowledge-({KEY_ID})\.(rsa|mldsa)\.pub\.pem")
KEY_TEXT = {"rsa": "Public-Key: (3072 bit)\nModulus:", "mldsa": "ML-DSA-87 Public-Key:"}
MANIFEST = "manifest.sha256"
SIGNATURES = {"rsa": "manifest.sha256.sig", "mldsa": "manifest.sha256.mldsa.sig"}
SIGNED = ("metadata.env", "build-manifest.json", "quarantined-ids.json", "validation-report.json", "knowledge.db")
FILES = {MANIFEST, *SIGNATURES.values(), *SIGNED}
FIELDS = {"DATASET_TYPE", "KEY_ID", "BUILD_SEQUENCE", "BUILT_AT", "NOT_AFTER", "SCHEMA_VERSION", "COMPARATOR_VERSION"}
SCHEMA = (1, 0)  # this Tracker reads the same major version up to this minor version
VALID, SKEW = timedelta(days=90), timedelta(days=1)  # SKEW: clock difference to the signing machine
LIMITS = Limits(max_members=len(FILES), max_file_bytes=8 * 1024**3, max_total_bytes=9 * 1024**3)
SPARE_BYTES = 1024**3
SMALL_BYTES = 65536


def _need(condition, message: str) -> None:
    if not condition:
        raise DataUpdateError(message)


def _time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    _need(parsed.tzinfo, f"시간대가 없는 시각입니다: {value}")
    return parsed


# --- signatures ---------------------------------------------------------------------------------------------

def _openssl(*arguments) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["openssl", *map(str, arguments)], capture_output=True, text=True, errors="replace", timeout=30, check=False)
    except subprocess.TimeoutExpired as exc:
        raise DataUpdateError("openssl이 응답하지 않습니다") from exc


def trusted_keys() -> tuple[dict[str, dict[str, Path]], list[str]]:
    """Public keys by KEY_ID without the revoked ones, and the KEY_IDs that cannot be used."""
    lines = [line.strip() for line in (KEYS / "revoked.txt").read_text(encoding="utf-8").splitlines()]
    revoked = {line for line in lines if line and not line.startswith("#")}
    _need(all(re.fullmatch(KEY_ID, line) for line in revoked), "폐기 목록(revoked.txt)에 KEY_ID가 아닌 줄이 있습니다")
    found: dict[str, dict[str, Path]] = {}
    for path in sorted(KEYS.iterdir()):
        if (match := KEY_FILE.fullmatch(path.name)) and match[1] not in revoked:
            found.setdefault(match[1], {})[match[2]] = path
    broken = [key_id for key_id, paths in found.items() if len(paths) != len(SIGNATURES) or not all(
        _openssl("pkey", "-pubin", "-in", path, "-noout", "-text").stdout.startswith(KEY_TEXT[algorithm]) for algorithm, path in paths.items())]
    return {key_id: paths for key_id, paths in found.items() if key_id not in broken}, broken


def _signer(folder: Path) -> str:
    """The KEY_ID whose two keys made the two signatures."""
    keys, broken = trusted_keys()
    hint = f". 쓸 수 없는 공개키(짝이 없거나 읽을 수 없거나 알고리즘이 다름, OpenSSL 3.5 이상 필요): {', '.join(broken)}" if broken else ""
    _need(keys, "등록된 지식 자료 공개키가 없습니다. 공개키가 든 Tracker 업데이트를 먼저 적용하십시오" + hint)
    manifest = folder / MANIFEST
    for key_id, paths in keys.items():
        if (_openssl("dgst", "-sha256", "-verify", paths["rsa"], "-signature", folder / SIGNATURES["rsa"], manifest).returncode == 0
                and _openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", paths["mldsa"], "-in", manifest,
                             "-sigfile", folder / SIGNATURES["mldsa"]).returncode == 0):
            return key_id
    raise DataUpdateError("지식 자료의 서명이 틀립니다. RSA와 ML-DSA 서명이 모두 폐기되지 않은 같은 KEY_ID의 키와 맞아야 합니다" + hint)


def _verify(folder: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Signatures, then metadata.env.  Reads no file before the one that vouches for it.  Returns metadata and hashes."""
    entries = list(folder.rglob("*"))
    _need({path.relative_to(folder).as_posix() for path in entries} == FILES and all(path.is_file() and not path.is_symlink() for path in entries),
          "지식 자료의 파일 목록이 다릅니다")
    for name in (MANIFEST, *SIGNATURES.values(), "metadata.env"):
        _need((folder / name).stat().st_size <= SMALL_BYTES, f"너무 큰 파일입니다: {name}")
    signer = _signer(folder)
    lines = [line.split("  ") for line in (folder / MANIFEST).read_text(encoding="utf-8").splitlines()]
    _need(all(len(line) == 2 for line in lines) and sorted(line[1] for line in lines) == sorted(SIGNED), "manifest.sha256의 파일 목록이 다릅니다")
    hashes = {name: digest for digest, name in lines}
    raw = (folder / "metadata.env").read_bytes()
    _need(hashlib.sha256(raw).hexdigest() == hashes["metadata.env"], "metadata.env가 서명된 해시와 다릅니다")
    pairs = [line.partition("=")[::2] for line in raw.decode("utf-8").splitlines()]
    metadata = dict(pairs)
    _need(len(pairs) == len(metadata) and set(metadata) == FIELDS, "metadata.env의 항목이 다릅니다")
    _need(metadata["DATASET_TYPE"] == "knowledge", f"자료 종류가 다릅니다: {metadata['DATASET_TYPE']}")
    _need(metadata["KEY_ID"] == signer, f"KEY_ID가 서명한 키와 다릅니다: {metadata['KEY_ID']}")
    _need(re.fullmatch(r"[0-9]{14}", metadata["BUILD_SEQUENCE"]), "BUILD_SEQUENCE 형식이 잘못되었습니다")  # YYYYMMDDHHMMSS in UTC
    major, minor = map(int, metadata["SCHEMA_VERSION"].split("."))
    _need(major == SCHEMA[0] and minor <= SCHEMA[1], f"이 Tracker가 읽을 수 없는 스키마 버전입니다: {metadata['SCHEMA_VERSION']}")
    return metadata, hashes


def _verify_hashes(folder: Path, hashes: dict[str, str]) -> None:
    for name in SIGNED:
        _need(_sha256(folder / name) == hashes[name], f"서명된 해시와 다른 파일입니다: {name}")


# --- state --------------------------------------------------------------------------------------------------

def read_state(settings: Settings) -> dict:
    path = _root(settings) / ".knowledge.json"
    if not path.exists() and not (_root(settings) / "releases-knowledge").exists():
        return {"current": None, "previous": None, "highestSequence": 0, "latestBuiltAt": None, "jobId": None, "removedBuilds": []}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        _need(state["format"] == "koda-knowledge-state-v1", "모르는 형식")
        return state
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise DataUpdateError(f"지식 자료 상태 파일(.knowledge.json)을 읽을 수 없습니다. 운영 문서의 지식 자료 복구 절차를 따르십시오: {exc}") from exc


def _write_state(settings: Settings, state: dict, job_id: str | None) -> None:
    _replace_json(_root(settings) / ".knowledge.json", {**state, "format": "koda-knowledge-state-v1", "jobId": job_id,
                                                        "updatedAt": datetime.now(timezone.utc).isoformat()})


def _release(settings: Settings, name: str) -> Path:
    _need(re.fullmatch(r"[0-9a-f]{32}", name or ""), "지식 자료의 이름이 잘못되었습니다")
    folder = _root(settings) / "releases-knowledge" / name
    _need(folder.is_dir() and not folder.is_symlink(), "검증한 지식 자료가 남아 있지 않습니다. 파일을 다시 올리십시오")
    return folder


def _prune(settings: Settings, state: dict) -> None:
    """Remove every release but the active one and the one before it."""
    keep = {release["name"] for release in (state["current"], state["previous"]) if release}
    for path in (_root(settings) / "releases-knowledge").iterdir():
        if path.name not in keep:
            shutil.rmtree(path, ignore_errors=True)


# --- import ------------------------------------------------------------------------------------------------

def _check_importable(metadata: dict[str, str], state: dict) -> None:
    """Expiry and order apply to a new activation only, never to a release this Tracker already activated."""
    now, built, expiry = datetime.now(timezone.utc), _time(metadata["BUILT_AT"]), _time(metadata["NOT_AFTER"])
    ordered = datetime.strptime(metadata["BUILD_SEQUENCE"], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    # One package from the future would make this Tracker refuse every later one.
    _need(max(ordered, built) <= now + SKEW, f"빌드 시각이 이 서버의 시계보다 뒤입니다. 서명한 장비와 이 서버의 시계를 확인하십시오: {metadata['BUILD_SEQUENCE']}, {metadata['BUILT_AT']}")
    # Setting the clock back must not revive an expired package.
    seen = max(now, _time(state["latestBuiltAt"])) if state["latestBuiltAt"] else now
    _need(seen < expiry, f"반입 기한이 지난 지식 자료입니다: {metadata['NOT_AFTER']}")
    _need(expiry <= now + VALID + SKEW, f"반입 기한이 {VALID.days}일보다 뒤입니다. 서명한 장비와 이 서버의 시계를 확인하십시오: {metadata['NOT_AFTER']}")
    _need(int(metadata["BUILD_SEQUENCE"]) > state["highestSequence"],
          f"이미 적용한 자료와 같거나 더 오래된 지식 자료입니다: {metadata['BUILD_SEQUENCE']}, 지금까지 적용한 최고 순번 {state['highestSequence']}")


def _sources(folder: Path) -> list[dict]:
    """The dates of each source and whether it is past its own age limit."""
    def moment(value: str) -> datetime:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)  # some sources give a date only

    now, result = datetime.now(timezone.utc), []
    for source in json.loads((folder / "build-manifest.json").read_text(encoding="utf-8"))["sources"]:
        data, checked = moment(source["data_date"]), moment(source["checked_at"])
        age = now - (checked if source["freshness"]["basis"] == "checkedAt" else data)
        result.append({"id": str(source["id"]), "dataDate": source["data_date"], "checkedAt": source["checked_at"],
                       "status": "stale" if age > timedelta(days=source["freshness"]["max_age_days"]) else "fresh"})
    return result


def _check_database(folder: Path, metadata: dict[str, str]) -> dict:
    """The signed bytes are a readable database of the shape its manifest declares.  Returns what the release has to say of itself."""
    built = json.loads((folder / "build-manifest.json").read_text(encoding="utf-8"))
    _need((str(built["build_sequence"]), built["built_at"], built["schema_version"], built["comparator_version"])
          == tuple(metadata[key] for key in ("BUILD_SEQUENCE", "BUILT_AT", "SCHEMA_VERSION", "COMPARATOR_VERSION")),
          "metadata.env와 build-manifest.json이 서로 다른 빌드의 것입니다")
    path = folder / "knowledge.db"
    with path.open("rb") as handle:
        head = handle.read(20)
    _need(head[:16] == b"SQLite format 3\0" and head[18:] == b"\1\1", "knowledge.db가 SQLite 파일이 아니거나 WAL 모드입니다")
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        schema = db.execute("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY type, name").fetchall()
        # The builder hashes the same rows as canonical JSON (knowledge_normalize.digest).
        _need(hashlib.sha256(json.dumps(schema, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest() == built["schema_hash"],
              "knowledge.db의 표 구성이 매니페스트와 다릅니다")
        meta = dict(db.execute("SELECT key, value FROM meta"))
        _need(all(meta.get(key) == str(built[key]) for key in ("build_id", "build_sequence", "logical_hash", "schema_hash", "schema_version",
                                                               "comparator_version", "comparator_vectors_sha256")),
              "매니페스트와 knowledge.db가 서로 다른 빌드의 것입니다")
        _need(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "knowledge.db가 손상되었습니다")
        counts = built["counts"]["tables"]
        _need(set(counts) == {name for kind, name, *_ in schema if kind == "table" and not name.startswith("name_fts")},
              "행 수를 적은 표의 목록이 knowledge.db와 다릅니다")
        for table, expected in counts.items():
            # The builder counts meta before it adds the logical hash.
            actual = db.execute(f'SELECT count(*) FROM "{table}"' + (" WHERE key <> 'logical_hash'" if table == "meta" else "")).fetchone()[0]
            _need(actual == expected, f"knowledge.db의 행 수가 매니페스트와 다릅니다: {table} {actual}, 매니페스트 {expected}")
    _sources(folder)  # refuse now what the status could not show later
    return {"buildId": built["build_id"],  # and the check failures that the publisher accepted, with the reason
            "overrides": [{key: str(item[key]) for key in ("source", "check", "reason")} for item in built["overrides"]]}


def stage(settings: Settings, archive: Path) -> dict:
    """Unpack and check one uploaded package.  The active release stays as it is.  Returns the release to activate."""
    state = read_state(settings)
    _need(archive.is_file(), "올린 파일이 남아 있지 않습니다. 다시 올리십시오")
    _need(archive_kind(archive) == "7z", "지식 자료는 knowledge_package.py가 만든 7z 파일만 받습니다")
    releases = _root(settings) / "releases-knowledge"
    if not releases.exists():  # the state comes first: releases without it mean that it was lost
        _root(settings).mkdir(parents=True, exist_ok=True)
        _write_state(settings, state, state["jobId"])
        releases.mkdir()
    _prune(settings, state)  # an earlier package that was checked but never applied, or an interrupted import
    _need(shutil.disk_usage(releases).free >= _expanded_size(archive, LIMITS) + SPARE_BYTES, "지식 자료를 풀 디스크 공간이 부족합니다")
    folder = releases / uuid.uuid4().hex
    folder.mkdir()
    try:
        _extract(archive, folder, LIMITS)
        metadata, hashes = _verify(folder)
        _check_importable(metadata, state)
        _verify_hashes(folder, hashes)
        described = _check_database(folder, metadata)
        _publish_permissions(folder)
        for name in FILES:  # the state file must never outlive the data it names
            with (folder / name).open("rb") as handle:
                os.fsync(handle.fileno())
    except BaseException as exc:
        shutil.rmtree(folder, ignore_errors=True)
        if isinstance(exc, (KeyError, TypeError, ValueError, sqlite3.Error)) and not isinstance(exc, DataUpdateError):
            raise DataUpdateError(f"지식 자료의 형식이 잘못되었습니다: {exc!r}") from exc
        raise
    return {"name": folder.name, **described, "sequence": metadata["BUILD_SEQUENCE"], "builtAt": metadata["BUILT_AT"],
            "notAfter": metadata["NOT_AFTER"], "keyId": metadata["KEY_ID"], "schemaVersion": metadata["SCHEMA_VERSION"],
            "comparatorVersion": metadata["COMPARATOR_VERSION"], "manifestSha256": _sha256(folder / MANIFEST)}


def apply(settings: Settings, release: dict, job_id: str) -> list[str]:
    """Activate a checked release.  Returns the build IDs that left this Tracker."""
    state = read_state(settings)
    if state["jobId"] == job_id:  # interrupted after it switched the release
        _prune(settings, state)
        return state["removedBuilds"]
    folder = _release(settings, release["name"])
    metadata, hashes = _verify(folder)
    _need(_sha256(folder / MANIFEST) == release["manifestSha256"], "검증한 뒤 지식 자료가 바뀌었습니다")
    _check_importable(metadata, state)
    _verify_hashes(folder, hashes)
    latest = max((metadata["BUILT_AT"], *filter(None, [state["latestBuiltAt"]])), key=_time)
    state = {"current": release, "previous": state["current"], "highestSequence": int(metadata["BUILD_SEQUENCE"]), "latestBuiltAt": latest,
             "removedBuilds": [state["previous"]["buildId"]] if state["previous"] else []}
    _write_state(settings, state, job_id)
    _prune(settings, state)
    return state["removedBuilds"]


def active_build(settings: Settings) -> str | None:
    return (read_state(settings)["current"] or {}).get("buildId")


def rollback(settings: Settings, job_id: str, expected: str | None) -> dict:
    """Go back from the active build ``expected`` to the release before it, after checking its signatures again."""
    state = read_state(settings)
    if state["jobId"] == job_id:
        return state["current"]
    _need(active_build(settings) == expected, "그사이 사용 중인 지식 자료가 바뀌었습니다. 상태를 새로 조회하십시오")  # e.g. requested twice
    target = state["previous"]
    _need(target, "되돌릴 이전 지식 자료가 없습니다")
    folder = _release(settings, target["name"])
    _verify_hashes(folder, _verify(folder)[1])
    _write_state(settings, {**state, "current": target, "previous": state["current"], "removedBuilds": []}, job_id)
    return target


def activated_by(settings: Settings, job_id: str) -> bool:
    """Whether this job already switched the active release, whatever failed afterwards."""
    try:
        return read_state(settings)["jobId"] == job_id
    except DataUpdateError:
        return False


def run_job(settings: Settings, action: str, payload: dict, job_id: str) -> dict:
    """One administrator-enqueued job of the data updater.  Returns the finished job's payload."""
    if action == "validate":
        release = stage(settings, Path(payload["archive"]))
        rest = {key: value for key, value in payload.items() if key != "archive"}
        return {**rest, "phase": "validated", "release": release, "version": release["buildId"], "dataAsOf": release["builtAt"],
                "manifestSha256": release["manifestSha256"]}
    if action == "apply":
        return {**payload, "phase": "applied", "removedBuilds": apply(settings, payload["release"], job_id)}
    if action == "rollback":
        release = rollback(settings, job_id, payload.get("expectedBaseVersion"))
        return {**payload, "phase": "applied", "version": release["buildId"], "dataAsOf": release["builtAt"], "removedBuilds": []}
    raise DataUpdateError("알 수 없는 지식 자료 작업입니다")


# --- reading ------------------------------------------------------------------------------------------------

_hashing = threading.Lock()


@lru_cache(maxsize=2)
def _verified(folder: Path, _identities) -> tuple[dict[str, str], str]:
    """The signed metadata and what is wrong with the files, so that a damaged release is not hashed again and again either."""
    metadata, hashes = _verify(folder)
    try:
        _verify_hashes(folder, hashes)
    except DataUpdateError as exc:
        return metadata, str(exc)
    return metadata, ""


def _checked(folder: Path) -> dict[str, str]:
    """The signed metadata of a release whose files are the signed ones."""
    watched = [*(folder / name for name in sorted(FILES)), *(path for path in sorted(KEYS.iterdir()) if path.is_file())]
    with _hashing:  # requests that arrive while 5 GB is being hashed wait for that one result
        metadata, problem = _verified(folder, tuple(_file_identity(path) for path in watched))
    _need(not problem, problem)
    return metadata


def approved(settings: Settings) -> tuple[Path, dict[str, str]] | None:
    """The active release and its signed metadata, or None without one.  Every reader must come through here.

    Files are hashed again only when one of them, a public key or the revocation list changed."""
    current = read_state(settings)["current"]
    if current is None:
        return None
    folder = _release(settings, current["name"])
    return folder, _checked(folder)


def open_build(settings: Settings) -> Build | None:
    """The active release, opened for reading, or None without one.  The caller closes it."""
    active = approved(settings)
    if active is None:
        return None
    folder, _ = active
    before = _file_identity(folder / "knowledge.db")
    build = Build(folder, hashed=True)
    try:
        # SQLite opens by path.  The file it opened is the checked one only if the path still leads to that same file.
        _checked(folder)
        _need(_file_identity(folder / "knowledge.db") == before, "읽는 사이에 지식 자료 파일이 바뀌었습니다")
    except BaseException:
        build.close()
        raise
    return build


def status(settings: Settings) -> dict:
    result = {"state": "empty", "available": False, "expired": False, "current": None, "previous": None, "sources": [],
              "keyIds": [], "brokenKeyIds": [], "error": None}
    try:
        keys, result["brokenKeyIds"] = trusted_keys()
        result["keyIds"] = sorted(keys)
        state = read_state(settings)
        result.update(current=state["current"], previous=state["previous"])
        if active := approved(settings):
            result.update(state="active", available=True, expired=datetime.now(timezone.utc) >= _time(active[1]["NOT_AFTER"]), sources=_sources(active[0]))
    except (OSError, ValueError) as exc:
        result.update(state="unavailable", error=str(exc))
    return result
