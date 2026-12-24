"""Signed knowledge packages: what is refused, what is activated, and how it goes back."""
from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sqlite3
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from test_ssvc import setup

from koda_tracker import knowledge_updates as knowledge
from koda_tracker import worker
from koda_tracker.archive_formats import create_archive
from koda_tracker.config import get_settings
from koda_tracker.data_updates import DataUpdateError
from koda_tracker.models import AuditEvent, Job, JobState, Role, User

BUNDLES = "/api/v1/vulnerability-data-bundles"
HEADERS = {"X-CSRF-Token": "csrf"}
SCHEMA = """CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE claim (n INTEGER PRIMARY KEY, value TEXT);
CREATE INDEX claim_value ON claim(value);
CREATE VIRTUAL TABLE name_fts USING fts5(key, tokenize='trigram');"""


def openssl(*arguments):
    subprocess.run(["openssl", *map(str, arguments)], check=True, capture_output=True)


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """Two complete key pairs: test-a and test-b."""
    folder = tmp_path_factory.mktemp("keys")
    for key_id in ("test-a", "test-b"):
        for algorithm, options in (("rsa", ("RSA", "-pkeyopt", "rsa_keygen_bits:3072")), ("mldsa", ("ML-DSA-87",))):
            name = f"koda-knowledge-{key_id}.{algorithm}"
            openssl("genpkey", "-algorithm", *options, "-out", folder / f"{name}.key.pem", "-outpubkey", folder / f"{name}.pub.pem")
    return folder


class Site:
    """A Tracker that trusts test-a, and a publisher that can make any package."""

    def __init__(self, tmp_path, keys):
        self.tmp, self.keys, self.count = tmp_path, keys, 0
        self.root, self.trusted = tmp_path / "runtime", tmp_path / "trusted"
        self.trusted.mkdir()
        (self.trusted / "revoked.txt").write_text("")
        self.trust("test-a")

    def trust(self, key_id, algorithms=("rsa", "mldsa")):
        for algorithm in algorithms:
            shutil.copy(self.keys / f"koda-knowledge-{key_id}.{algorithm}.pub.pem", self.trusted)

    def package(self, sequence=20261224111046, *, key="test-a", mldsa_key=None, built_at="2026-12-24T11:13:49+00:00", days=90, metadata=(), manifest=(),
                database=None, before_sign=None, after_sign=None, suffix=".7z"):
        self.count += 1
        folder = self.tmp / f"package-{self.count}"
        folder.mkdir()
        build = {"build_id": f"build-{sequence}", "build_sequence": sequence, "logical_hash": "1" * 64, "schema_version": "1.0",
                 "comparator_version": "1.0", "comparator_vectors_sha256": "2" * 64}
        with sqlite3.connect(folder / "knowledge.db") as db:
            db.executescript(SCHEMA)
            rows = db.execute("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").fetchall()
            build["schema_hash"] = hashlib.sha256(json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            db.executemany("INSERT INTO meta VALUES(?, ?)", [(name, str(value)) for name, value in build.items()])
            db.executemany("INSERT INTO claim(value) VALUES(?)", [("한글",), ("b",)])
        db.close()
        if database:
            with sqlite3.connect(folder / "knowledge.db") as db:
                db.executescript(database)
            db.close()
        today = datetime.now(UTC).date().isoformat()
        build |= {"built_at": built_at, "counts": {"tables": {"meta": 6, "claim": 2}}, "overrides": [], "sources": [
            {"id": "nvd", "data_date": today, "checked_at": built_at, "freshness": {"basis": "dataDate", "max_age_days": 3}},
            {"id": "kisa", "data_date": today, "checked_at": "2020-01-01T00:00:00+00:00", "freshness": {"basis": "checkedAt", "max_age_days": 7}},
        ]} | dict(manifest)
        (folder / "build-manifest.json").write_text(json.dumps(build))
        (folder / "quarantined-ids.json").write_text("[]")
        (folder / "validation-report.json").write_text("{}")
        fields = {"DATASET_TYPE": "knowledge", "KEY_ID": key, "BUILD_SEQUENCE": sequence, "BUILT_AT": built_at,
                  "NOT_AFTER": (datetime.now(UTC) + timedelta(days=days)).isoformat(timespec="seconds"), "SCHEMA_VERSION": "1.0", "COMPARATOR_VERSION": "1.0"}
        (folder / "metadata.env").write_text("".join(f"{name}={value}\n" for name, value in (fields | dict(metadata)).items()))
        if before_sign:
            before_sign(folder)
        manifest = folder / "manifest.sha256"
        manifest.write_text("".join(f"{hashlib.sha256((folder / name).read_bytes()).hexdigest()}  {name}\n" for name in knowledge.SIGNED))
        openssl("dgst", "-sha256", "-sign", self.keys / f"koda-knowledge-{key}.rsa.key.pem", "-out", folder / "manifest.sha256.sig", manifest)
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.keys / f"koda-knowledge-{mldsa_key or key}.mldsa.key.pem", "-in", manifest,
                "-out", folder / "manifest.sha256.mldsa.sig")
        if after_sign:
            after_sign(folder)
        return create_archive(folder, self.tmp / f"package-{self.count}{suffix}")

    def activate(self, sequence, job=None, **options):
        return knowledge.apply(get_settings(), knowledge.stage(get_settings(), self.package(sequence, **options)), job or f"job-{sequence}")

    def active(self):
        state = knowledge.read_state(get_settings())
        return tuple(state[name] and state[name]["buildId"] for name in ("current", "previous"))

    def folders(self):
        return {path.name for path in (self.root / "releases-knowledge").iterdir()}


@pytest.fixture
def site(tmp_path, keys, monkeypatch):
    site = Site(tmp_path, keys)
    monkeypatch.setattr(knowledge, "KEYS", site.trusted)
    monkeypatch.setenv("TRACKER_GRYPE_DB_DIR", str(site.root / "current" / "grype-db"))
    monkeypatch.setenv("TRACKER_DATA_UPDATE_SPOOL_DIR", str(tmp_path / "spool"))  # its own volume, as in compose.yaml
    monkeypatch.setenv("TRACKER_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    get_settings.cache_clear()
    yield site
    get_settings.cache_clear()


def flip(name):
    def change(folder):
        raw = bytearray((folder / name).read_bytes())
        raw[-1] ^= 1
        (folder / name).write_bytes(raw)
    return change


REFUSED = {
    "RSA 서명 없음": (dict(after_sign=lambda folder: (folder / "manifest.sha256.sig").unlink()), "파일 목록"),
    "ML-DSA 서명 없음": (dict(after_sign=lambda folder: (folder / "manifest.sha256.mldsa.sig").unlink()), "파일 목록"),
    "RSA 서명 틀림": (dict(after_sign=flip("manifest.sha256.sig")), "서명이 틀립니다"),
    "ML-DSA 서명 틀림": (dict(after_sign=flip("manifest.sha256.mldsa.sig")), "서명이 틀립니다"),
    "두 서명의 KEY_ID가 다름": (dict(mldsa_key="test-b"), "서명이 틀립니다"),
    "등록되지 않은 키": (dict(key="test-b"), "서명이 틀립니다"),
    "KEY_ID를 바꿔 적음": (dict(metadata={"KEY_ID": "test-b"}), "KEY_ID가 서명한 키와"),
    "서명 뒤 매니페스트 바꿈": (dict(after_sign=lambda folder: (folder / "manifest.sha256").write_text("")), "서명이 틀립니다"),
    "서명 뒤 메타데이터 바꿈": (dict(after_sign=flip("metadata.env")), "metadata.env가 서명된"),
    "서명 뒤 자료 바꿈": (dict(after_sign=flip("knowledge.db")), "서명된 해시와 다른 파일입니다: knowledge.db"),
    "서명 뒤 보고서 바꿈": (dict(after_sign=flip("validation-report.json")), "서명된 해시와 다른"),
    "모르는 파일": (dict(after_sign=lambda folder: (folder / "extra.txt").write_text("x")), "too many members"),
    "이름만 바꾼 파일": (dict(after_sign=lambda folder: (folder / "quarantined-ids.json").rename(folder / "other.json")), "파일 목록"),
    "하위 폴더": (dict(after_sign=lambda folder: ((folder / "sub").mkdir(), (folder / "metadata.env").rename(folder / "sub/metadata.env"))), "파일 목록"),
    "7z가 아닌 파일": (dict(suffix=".tar.gz"), "7z 파일만"),
    "너무 큰 메타데이터": (dict(before_sign=lambda folder: (folder / "metadata.env").write_text("A=" + "x" * 70000)), "너무 큰"),
    "다른 종류": (dict(metadata={"DATASET_TYPE": "unified"}), "자료 종류"),
    "모르는 항목": (dict(metadata={"EXTRA": "1"}), "항목"),
    "만료됨": (dict(days=-1), "기한이 지난"),
    "만료일이 너무 멂": (dict(days=92), "90일보다 뒤"),
    "앞날의 빌드 시각": (dict(built_at=(datetime.now(UTC) + timedelta(days=60)).isoformat()), "시계보다 뒤"),
    "앞날의 순번": (dict(sequence=20991231000000), "시계보다 뒤"),
    "시각이 아닌 순번": (dict(sequence=99999999999999), "형식이 잘못"),
    "시간대 없는 시각": (dict(metadata={"NOT_AFTER": "2027-01-01T00:00:00"}), "시간대"),
    "순번 형식": (dict(metadata={"BUILD_SEQUENCE": "99"}), "BUILD_SEQUENCE 형식"),
    "스키마 major가 다름": (dict(metadata={"SCHEMA_VERSION": "2.0"}, manifest={"schema_version": "2.0"}), "스키마 버전"),
    "스키마 minor가 높음": (dict(metadata={"SCHEMA_VERSION": "1.1"}, manifest={"schema_version": "1.1"}), "스키마 버전"),
    "빌드 매니페스트와 순번이 다름": (dict(metadata={"BUILD_SEQUENCE": "20261224111047"}), "서로 다른 빌드"),
    "DB가 다른 빌드의 것": (dict(database="UPDATE meta SET value='build-other' WHERE key='build_id'"), "서로 다른 빌드"),
    "뷰가 추가됨": (dict(database="CREATE VIEW extra AS SELECT 1"), "표 구성"),
    "sqlite로 시작하는 뷰가 추가됨": (dict(database="CREATE VIEW sqliteXevil AS SELECT 1"), "표 구성"),
    "트리거가 추가됨": (dict(database="CREATE TRIGGER extra AFTER INSERT ON claim BEGIN SELECT 1; END"), "표 구성"),
    "행이 모자람": (dict(database="DELETE FROM claim WHERE n = 2"), "행 수"),
    "매니페스트의 표 이름이 다름": (dict(manifest={"counts": {"tables": {"claim_missing": 1}}}), "표의 목록"),
    "매니페스트가 행 수를 빠뜨림": (dict(manifest={"counts": {"tables": {"meta": 6}}}), "표의 목록"),
    "출처 기준일이 없음": (dict(manifest={"sources": [{"id": "nvd"}]}), "형식이 잘못"),
    "출처 기준일이 비어 있음": (dict(manifest={"sources": [{"id": "kisa", "data_date": None, "checked_at": "2026-12-24", "freshness": {"basis": "checkedAt", "max_age_days": 7}}]}), "형식이 잘못"),
    "허용 기록에 사유가 없음": (dict(manifest={"overrides": [{"source": "kisa", "check": "drop"}]}), "형식이 잘못"),
    "WAL 모드": (dict(database="PRAGMA journal_mode=WAL"), "WAL"),
    "SQLite가 아님": (dict(before_sign=lambda folder: (folder / "knowledge.db").write_bytes(b"x" * 4096)), "SQLite 파일이 아니거나"),
    "빌드 매니페스트가 JSON이 아님": (dict(before_sign=lambda folder: (folder / "build-manifest.json").write_text("{")), "형식이 잘못"),
    "빌드 매니페스트에 항목이 없음": (dict(before_sign=lambda folder: (folder / "build-manifest.json").write_text("{}")), "형식이 잘못"),
}


@pytest.mark.parametrize("name", REFUSED)
def test_refused_package_leaves_the_active_release(site, name):
    options, message = REFUSED[name]
    site.activate(20261201000000)
    before, folders = knowledge.read_state(get_settings()), site.folders()
    with pytest.raises(DataUpdateError, match=message):
        knowledge.stage(get_settings(), site.package(**options))
    assert knowledge.read_state(get_settings()) == before
    assert site.folders() == folders
    assert knowledge.status(get_settings())["available"]


def test_damaged_database_page_is_refused(site):
    def damage(folder):
        raw = bytearray((folder / "knowledge.db").read_bytes())
        with sqlite3.connect(folder / "knowledge.db") as db:
            page, size = db.execute("SELECT rootpage FROM sqlite_master WHERE name='claim_value'").fetchone()[0], db.execute("PRAGMA page_size").fetchone()[0]
        db.close()
        raw[page * size - 4] ^= 1
        (folder / "knowledge.db").write_bytes(raw)
    with pytest.raises(DataUpdateError, match="손상"):
        knowledge.stage(get_settings(), site.package(before_sign=damage))


def test_nothing_is_opened_before_what_vouches_for_it(site, monkeypatch):
    def never(*_):
        raise AssertionError("opened too early")
    monkeypatch.setattr(knowledge, "_check_database", never)
    for options in (dict(after_sign=flip("knowledge.db")), dict(after_sign=flip("manifest.sha256.mldsa.sig")), dict(days=-1)):
        with pytest.raises(DataUpdateError):
            knowledge.stage(get_settings(), site.package(**options))
    monkeypatch.setattr(knowledge, "_verify_hashes", never)
    for options in (dict(after_sign=flip("manifest.sha256.sig")), dict(days=-1), dict(metadata={"DATASET_TYPE": "unified"})):
        with pytest.raises(DataUpdateError):
            knowledge.stage(get_settings(), site.package(**options))


def test_order_two_releases_kept_and_rollback(site):
    assert knowledge.status(get_settings())["state"] == "empty" and knowledge.approved(get_settings()) is None
    with pytest.raises(DataUpdateError, match="이전 지식 자료가 없습니다"):
        knowledge.rollback(get_settings(), "r0", None)
    assert site.activate(20261201000000) == []
    for sequence in (20261201000000, 20261130000000):
        with pytest.raises(DataUpdateError, match="더 오래된"):
            knowledge.stage(get_settings(), site.package(sequence))
    assert site.activate(20261202000000) == []
    assert site.activate(20261203000000) == ["build-20261201000000"]
    assert site.active() == ("build-20261203000000", "build-20261202000000") and len(site.folders()) == 2
    assert knowledge.rollback(get_settings(), "r1", "build-20261203000000")["buildId"] == "build-20261202000000"
    assert site.active() == ("build-20261202000000", "build-20261203000000")
    with pytest.raises(DataUpdateError, match="그사이"):  # the same request sent twice must not cancel itself out
        knowledge.rollback(get_settings(), "r2", "build-20261203000000")
    folder, metadata = knowledge.approved(get_settings())
    assert metadata["BUILD_SEQUENCE"] == "20261202000000" and (folder / "knowledge.db").is_file()
    with pytest.raises(DataUpdateError, match="더 오래된"):  # going back does not lower the highest sequence
        knowledge.stage(get_settings(), site.package(20261203000000))
    assert site.activate(20261204000000) == ["build-20261203000000"]


def test_order_and_expiry_are_checked_again_when_applied(site, monkeypatch):
    settings = get_settings()
    older = knowledge.stage(settings, site.package(20261201000000))
    kept = shutil.copytree(site.root / "releases-knowledge" / older["name"], site.tmp / "kept")
    site.activate(20261202000000)
    with pytest.raises(DataUpdateError, match="남아 있지 않습니다"):
        knowledge.apply(settings, older, "late")
    shutil.copytree(kept, site.root / "releases-knowledge" / older["name"])
    with pytest.raises(DataUpdateError, match="더 오래된"):
        knowledge.apply(settings, older, "late")

    newer = knowledge.stage(settings, site.package(20261203000000, days=90))
    monkeypatch.setattr(knowledge, "VALID", timedelta(days=1))
    with pytest.raises(DataUpdateError, match="기한이"):
        knowledge.apply(settings, newer, "late")
    monkeypatch.undo()
    monkeypatch.setattr(knowledge, "KEYS", site.trusted)
    database = site.root / "releases-knowledge" / newer["name"] / "knowledge.db"
    raw = database.read_bytes()
    database.write_bytes(raw + b"x")
    with pytest.raises(DataUpdateError, match="서명된 해시와"):
        knowledge.apply(settings, newer, "late")
    assert site.active()[0] == "build-20261202000000"


def test_clock_set_back_does_not_revive_an_expired_package(site):
    site.activate(20261201000000, built_at=(datetime.now(UTC) + timedelta(hours=20)).isoformat())
    with pytest.raises(DataUpdateError, match="기한이 지난"):
        knowledge.stage(get_settings(), site.package(20261202000000, days=0.5))


def test_release_swapped_for_another_signed_one_is_not_applied(site):
    release = knowledge.stage(get_settings(), site.package(20261201000000))
    folder = site.root / "releases-knowledge" / release["name"]
    shutil.move(folder, site.tmp / "first")
    other = knowledge.stage(get_settings(), site.package(20261202000000))
    shutil.move(site.root / "releases-knowledge" / other["name"], folder)
    with pytest.raises(DataUpdateError, match="검증한 뒤"):
        knowledge.apply(get_settings(), release, "job")
    assert site.active() == (None, None)


def test_expired_active_release_stays_usable_and_can_be_returned_to(site, monkeypatch):
    site.activate(20261201000000)
    site.activate(20261202000000)
    later = datetime.now(UTC) + timedelta(days=100)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return later
    monkeypatch.setattr(knowledge, "datetime", Clock)
    status = knowledge.status(get_settings())
    assert status["available"] and status["expired"]
    assert knowledge.rollback(get_settings(), "r1", "build-20261202000000")["buildId"] == "build-20261201000000"


def test_unusable_key_is_named_and_does_not_disable_the_others(site):
    site.activate(20261201000000)
    for algorithm in ("rsa", "mldsa"):  # sorts before test-a
        (site.trusted / f"koda-knowledge-broken.{algorithm}.pub.pem").write_text("x")
    status = knowledge.status(get_settings())
    assert (status["state"], status["keyIds"], status["brokenKeyIds"]) == ("active", ["test-a"], ["broken"])
    with pytest.raises(DataUpdateError, match="쓸 수 없는 공개키.*broken"):
        knowledge.stage(get_settings(), site.package(20261202000000, key="test-b"))


def test_revocation_list_that_cannot_be_read_stops_everything(site, monkeypatch):
    site.activate(20261201000000)
    for line in ("test-a  # leaked", "TEST-A", "test-a.rsa", "\ufefftest-a"):
        (site.trusted / "revoked.txt").write_text(line + "\n", encoding="utf-8")
        assert "폐기 목록" in knowledge.status(get_settings())["error"]
        with pytest.raises(DataUpdateError, match="폐기 목록"):
            knowledge.stage(get_settings(), site.package(20261202000000))
    (site.trusted / "revoked.txt").write_text("")

    def slow(*_, **__):
        raise subprocess.TimeoutExpired("openssl", 30)
    monkeypatch.setattr(knowledge.subprocess, "run", slow)
    assert knowledge.status(get_settings())["state"] == "unavailable"


def test_revoked_or_missing_key_stops_import_reading_and_rollback(site):
    settings = get_settings()
    site.activate(20261201000000)
    site.trust("test-b")
    site.activate(20261202000000, key="test-b")
    assert knowledge.status(settings)["keyIds"] == ["test-a", "test-b"]
    (site.trusted / "revoked.txt").write_text("# 폐기\ntest-b\n")
    status = knowledge.status(settings)
    assert (status["state"], status["available"], status["keyIds"]) == ("unavailable", False, ["test-a"]) and "서명" in status["error"]
    with pytest.raises(DataUpdateError, match="서명이 틀립니다"):
        knowledge.stage(settings, site.package(20261203000000, key="test-b"))
    knowledge.rollback(settings, "r1", "build-20261202000000")
    assert knowledge.status(settings)["available"]
    with pytest.raises(DataUpdateError, match="서명이 틀립니다"):  # the revoked release cannot come back
        knowledge.rollback(settings, "r2", "build-20261201000000")
    (site.trusted / "koda-knowledge-test-a.mldsa.pub.pem").unlink()  # half a key pair is no key
    with pytest.raises(DataUpdateError, match="공개키가 없습니다"):
        knowledge.stage(settings, site.package(20261203000000))
    shutil.copy(site.trusted / "koda-knowledge-test-a.rsa.pub.pem", site.trusted / "koda-knowledge-test-a.mldsa.pub.pem")
    with pytest.raises(DataUpdateError, match="알고리즘이 다름"):
        knowledge.stage(settings, site.package(20261203000000))


def test_changed_release_is_not_read_or_returned_to(site, monkeypatch):
    settings = get_settings()
    site.activate(20261201000000)
    site.activate(20261202000000)
    state = knowledge.read_state(settings)
    for name in ("current", "previous"):
        database = site.root / "releases-knowledge" / state[name]["name"] / "knowledge.db"
        database.write_bytes(database.read_bytes() + b"x")
    assert knowledge.status(settings)["state"] == "unavailable"
    with monkeypatch.context() as patch:  # 5 GB are not hashed again for every request
        patch.setattr(knowledge, "_verify_hashes", lambda *_: pytest.fail("hashed again"))
        with pytest.raises(DataUpdateError, match="서명된 해시와"):
            knowledge.approved(settings)
    with pytest.raises(DataUpdateError, match="서명된 해시와"):
        knowledge.rollback(settings, "r1", "build-20261202000000")
    assert knowledge.read_state(settings) == state


def test_broken_or_lost_state_file_is_not_treated_as_a_new_installation(site):
    site.activate(20261201000000)
    for content in ("{", "[]", "{}", None):
        (site.root / ".knowledge.json").unlink()
        if content:
            (site.root / ".knowledge.json").write_text(content)
        assert knowledge.status(get_settings())["state"] == "unavailable"
        with pytest.raises(DataUpdateError, match="상태 파일"):
            knowledge.stage(get_settings(), site.package(20261202000000))
    assert len(site.folders()) == 1


def test_interrupted_apply_is_finished_and_not_repeated(site, monkeypatch):
    settings = get_settings()
    site.activate(20261201000000)
    release = knowledge.stage(settings, site.package(20261202000000))

    def crash(*_):
        raise KeyboardInterrupt
    monkeypatch.setattr(knowledge, "_replace_json", crash)
    with pytest.raises(KeyboardInterrupt):
        knowledge.apply(settings, release, "job")
    assert site.active() == ("build-20261201000000", None)
    monkeypatch.undo()
    monkeypatch.setattr(knowledge, "KEYS", site.trusted)
    knowledge.apply(settings, release, "job")
    state = knowledge.read_state(settings)
    knowledge.apply(settings, release, "job")  # the same job again after a restart
    assert knowledge.read_state(settings) == state and site.active() == ("build-20261202000000", "build-20261201000000")
    knowledge.rollback(settings, "back", "build-20261202000000")
    knowledge.rollback(settings, "back", "build-20261202000000")
    assert site.active() == ("build-20261201000000", "build-20261202000000")


def test_missing_upload_and_full_disk_are_refused_before_unpacking(site, monkeypatch):
    with pytest.raises(DataUpdateError, match="다시 올리십시오"):
        knowledge.stage(get_settings(), site.tmp / "gone.archive")
    monkeypatch.setattr(knowledge, "SPARE_BYTES", 1 << 60)
    with pytest.raises(DataUpdateError, match="디스크 공간"):
        knowledge.stage(get_settings(), site.package())
    assert site.folders() == set()


def test_shipped_key_folder():
    """What the Tracker image trusts: complete pairs of the right algorithm, and never a test key."""
    keys, broken = knowledge.trusted_keys()
    assert broken == [] and not any(key_id.startswith("test-") for key_id in keys)
    names = {path.name for path in knowledge.KEYS.iterdir()} - {"README.md", "revoked.txt"}
    assert all(knowledge.KEY_FILE.fullmatch(name) and "PRIVATE" not in (knowledge.KEYS / name).read_text() for name in names)
    # openssl writes public keys as 0600, which the service could not read in the image.
    assert "RUN chmod -R a+rX koda_tracker" in (Path(__file__).parents[2] / "apps/api/Dockerfile").read_text()


# --- through the API and the updater process ---------------------------------------------------------------

@pytest.fixture
def web(setup, site, monkeypatch):
    db, client, _run, _revision = setup
    db.get(User, "u").role = Role.ADMIN
    db.commit()
    from koda_tracker.main import app
    client.app.include_router(app.router)
    monkeypatch.setattr(worker, "SessionLocal", lambda: db)
    return db, client


def job(client, response):
    assert response.status_code == 202, response.text
    assert asyncio.run(worker.process_data_update_one())
    return client.get(f"{BUNDLES}/jobs/{response.json()['id']}").json()


def upload(client, package):
    return job(client, client.post(f"{BUNDLES}/upload?kind=knowledge", content=package.read_bytes(), headers=HEADERS))


def test_upload_apply_rollback_and_audit(site, web):
    db, client = web
    status = lambda: client.get(f"{BUNDLES}/knowledge/status").json()
    assert (status()["state"], status()["current"], status()["lastJob"]) == ("empty", None, None)
    for sequence in (20261201000000, 20261202000000, 20261203000000):
        accepted = [{"source": "kisa", "check": "drop", "reason": f"사유 {sequence}"}]
        validated = upload(client, site.package(sequence, manifest={"overrides": [accepted[0] | {"input": "0" * 64}]}))
        assert (validated["state"], validated["version"]) == ("completed", f"build-{sequence}"), validated
        assert validated["release"]["overrides"] == accepted  # shown before it is applied
        assert not status()["current"] or status()["current"]["sequence"] != str(sequence)  # checking alone activates nothing
        applied = job(client, client.post(f"{BUNDLES}/jobs/{validated['id']}/apply", headers=HEADERS))
        assert applied["state"] == "completed", applied
    assert applied["removedBuilds"] == ["build-20261201000000"]
    assert (status()["state"], status()["current"]["sequence"], status()["lastJob"]["id"]) == ("active", "20261203000000", applied["id"])
    assert status()["current"]["overrides"] == accepted
    assert [(source["id"], source["status"]) for source in status()["sources"]] == [("nvd", "fresh"), ("kisa", "stale")]

    refused = upload(client, site.package(20261203000000))
    assert refused["state"] == "failed" and "더 오래된" in refused["error"] and status()["lastJob"]["error"] == refused["error"]
    back = job(client, client.post(f"{BUNDLES}/knowledge/rollback", headers=HEADERS))
    assert (back["state"], back["version"]) == ("completed", "build-20261202000000")
    assert status()["current"]["sequence"] == "20261202000000"
    assert client.post(f"{BUNDLES}/knowledge/rollback?version=build-1", headers=HEADERS).status_code == 422
    assert not list((site.tmp / "spool").glob("upload-*"))

    events = [(event.action, event.detail) for event in db.scalars(select(AuditEvent).order_by(AuditEvent.created_at))]
    actions = [action for action, _ in events]
    assert {"vuln_data.upload", "vuln_data.apply", "vuln_data.rollback", "knowledge.validate.complete", "knowledge.apply.complete",
            "knowledge.rollback.complete", "knowledge.validate.refuse"} <= set(actions)
    assert "더 오래된" in dict(events)["knowledge.validate.refuse"]["reason"]


def test_apply_that_fails_after_the_switch_is_finished_by_a_second_run(site, web, monkeypatch):
    db, client = web
    site.activate(20261201000000)
    site.activate(20261202000000)
    validated = upload(client, site.package(20261203000000))
    prune = knowledge._prune

    def fail(*_):
        raise OSError("disk")
    monkeypatch.setattr(knowledge, "_prune", fail)
    waiting = job(client, client.post(f"{BUNDLES}/jobs/{validated['id']}/apply", headers=HEADERS))
    assert (waiting["state"], waiting["error"]) == ("queued", None) and site.active()[0] == "build-20261203000000"
    monkeypatch.setattr(knowledge, "_prune", prune)
    assert asyncio.run(worker.process_data_update_one())
    done = client.get(f"{BUNDLES}/jobs/{waiting['id']}").json()
    assert (done["state"], done["removedBuilds"]) == ("completed", ["build-20261201000000"]) and len(site.folders()) == 2
    assert "knowledge.apply.refuse" not in set(db.scalars(select(AuditEvent.action)))

    monkeypatch.setattr(knowledge, "_prune", fail)  # a lasting failure must not block the jobs behind it
    db.get(Job, waiting["id"]).state = JobState.QUEUED
    db.commit()
    runs = 0
    while asyncio.run(worker.process_data_update_one()):
        runs += 1
        assert runs < 10
    assert client.get(f"{BUNDLES}/jobs/{waiting['id']}").json()["error"] == "disk"


def test_two_rollback_requests_go_back_once(site, web):
    _db, client = web
    site.activate(20261201000000)
    site.activate(20261202000000)
    first, second = (client.post(f"{BUNDLES}/knowledge/rollback", headers=HEADERS) for _ in range(2))
    assert job(client, first)["state"] == "completed"
    assert "그사이" in job(client, second)["error"] and site.active()[0] == "build-20261201000000"
    # A repeat after the first one finished, from a page that still shows the old build.
    assert client.post(f"{BUNDLES}/unified/rollback?expectedBaseVersion=x", headers=HEADERS).status_code == 422
    late = client.post(f"{BUNDLES}/knowledge/rollback?expectedBaseVersion=build-20261202000000", headers=HEADERS)
    assert "그사이" in job(client, late)["error"] and site.active()[0] == "build-20261201000000"
    (site.root / ".knowledge.json").unlink()
    assert client.post(f"{BUNDLES}/knowledge/rollback", headers=HEADERS).status_code == 409


def test_only_vulnerability_administrators(site, web):
    _db, client = web
    viewer = {"Cookie": "koda_session=viewer"}
    assert client.get(f"{BUNDLES}/knowledge/status", headers=viewer).status_code == 403
    for path in ("upload?kind=knowledge", "knowledge/rollback"):
        assert client.post(f"{BUNDLES}/{path}", content=b"x", headers=HEADERS | viewer).status_code == 403
        assert client.post(f"{BUNDLES}/{path}", content=b"x").status_code == 403  # no CSRF token


def test_unified_data_and_analysis_are_untouched(site, web):
    db, client = web
    db.add(Job(kind="analyze", state=JobState.RUNNING, payload={}))  # detection does not read knowledge, so nothing has to wait
    db.commit()
    validated = upload(client, site.package(20261201000000))
    assert not (site.root / "releases").exists() and not (site.root / ".managed.json").exists()
    queued = client.post(f"{BUNDLES}/jobs/{validated['id']}/apply", headers=HEADERS)
    assert client.get(f"{BUNDLES}/unified/status").json()["pendingJobs"] == []
    assert client.get(f"{BUNDLES}/knowledge/status").json()["lastJob"]["id"] == queued.json()["id"]
    assert job(client, queued)["state"] == "completed"
    assert client.get(f"{BUNDLES}/unified/status").json()["available"] is False

    checked = upload(client, site.package(20261202000000))
    db.add(Job(kind="vulnerability_data_update", payload={"action": "purge", "kind": "unified"}))
    db.scalar(select(Job).where(Job.kind == "analyze")).state = JobState.COMPLETED
    db.commit()
    waiting = [client.post(f"{BUNDLES}/jobs/{checked['id']}/apply", headers=HEADERS),
               client.post(f"{BUNDLES}/upload?kind=knowledge", content=site.package(20261203000000).read_bytes(), headers=HEADERS)]
    for _ in range(3):  # the purge, then both knowledge jobs
        assert asyncio.run(worker.process_data_update_one())
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "vuln_data.purge.complete"))
    states = [client.get(f"{BUNDLES}/jobs/{response.json()['id']}").json()["state"] for response in waiting]
    assert states == ["completed", "completed"] and site.active() == ("build-20261202000000", "build-20261201000000")

    db.add(Job(kind="vulnerability_data_update", payload={"action": "purge", "kind": "unified"}))
    db.commit()
    assert client.get(f"{BUNDLES}/knowledge/status").json()["lastJob"]["id"] == waiting[1].json()["id"]  # not the newer purge
    assert asyncio.run(worker.process_data_update_one())
    assert job(client, client.post(f"{BUNDLES}/jobs/{waiting[1].json()['id']}/apply", headers=HEADERS))["state"] == "completed"  # checked before the purge
    assert site.active()[0] == "build-20261203000000"


def test_wrong_kind_is_refused_both_ways(site, web):
    _db, client = web
    package = site.package()
    other = job(client, client.post(f"{BUNDLES}/upload?kind=unified", content=package.read_bytes(), headers=HEADERS))
    assert other["state"] == "failed"
    unified = site.package(metadata={"DATASET_TYPE": "unified"})
    assert "자료 종류" in upload(client, unified)["error"]
