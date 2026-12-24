"""What each source says about one finding, read from the active knowledge release."""
from __future__ import annotations

import copy
import hashlib
import itertools
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_knowledge_updates import keys, site
from test_ssvc import FINDING, setup

from koda_tracker import knowledge_evidence, knowledge_updates
from koda_tracker import knowledge_query as kq
from koda_tracker import knowledge_versions as versions
from koda_tracker.config import get_settings
from koda_tracker.models import Role, User

SMALL = json.loads((Path(__file__).parent / "fixtures/knowledge-build.json").read_text())
# Edited in koda-vuln-data and copied here, so that the lookup command and this screen give the same answer.
SHARED = {
    "knowledge_query.py": "861043993f9e67077f7809b7cb88a4ebb7686a6697d3712ef0c8c06eb2709237",
    "knowledge_versions.py": "df263b746f18a3a9580e4d25069931933d60f260fbaecd515bccadcd69f5d16d",
    "schema/version-vectors.json": "7d59ea037b297ba9d7620379b80847f9ffbeeaf18e8dd91fc831f0392cac20d8",
}
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core"


def small_build(age=timedelta(0), script=""):
    """Puts the small build in a package in place of the empty one, before it is signed."""
    def change(folder):
        built_at = (datetime.now(UTC) - age).isoformat(timespec="seconds")
        manifest = copy.deepcopy(SMALL["manifest"]) | {"built_at": built_at}
        (folder / "knowledge.db").unlink()
        with sqlite3.connect(folder / "knowledge.db") as db:
            for statement in SMALL["schema"]:
                db.execute(statement)
            for table, rows in SMALL["rows"].items():
                db.executemany(f"INSERT INTO \"{table}\" VALUES({','.join('?' * len(rows[0]))})", rows)
            db.executescript(script)
            schema = db.execute("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY type, name").fetchall()
            manifest["schema_hash"] = hashlib.sha256(json.dumps(schema, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
            db.execute("UPDATE meta SET value = ? WHERE key = 'schema_hash'", (manifest["schema_hash"],))
            tables = manifest["counts"]["tables"]
            tables |= {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("claim", "entity", "identifier")}
        db.close()
        (folder / "build-manifest.json").write_text(json.dumps(manifest))
        fields = dict(line.split("=", 1) for line in (folder / "metadata.env").read_text().splitlines())
        fields |= {"BUILD_SEQUENCE": manifest["build_sequence"], "BUILT_AT": built_at, "SCHEMA_VERSION": manifest["schema_version"],
                   "COMPARATOR_VERSION": manifest["comparator_version"]}
        (folder / "metadata.env").write_text("".join(f"{name}={value}\n" for name, value in fields.items()))
    return change


def activate(site, **options):
    return site.activate(int(SMALL["manifest"]["build_sequence"]), before_sign=small_build(**options))


@pytest.fixture
def web(setup, site):
    db, client, run, revision = setup
    client.app.include_router(knowledge_evidence.router)

    def ask(**finding):
        revision.findings = [copy.deepcopy(FINDING) | finding]
        db.commit()
        response = client.get("/api/v1/sbom-runs/run/findings/0/evidence?analysisId=revision")
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        return response.json()
    client.ask = ask
    return client


def test_shared_files_are_the_ones_of_koda_vuln_data():
    folder = Path(kq.__file__).parent
    assert {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in SHARED} == SHARED, \
        "security-data에서 고치고 세 파일을 함께 복사하세요"
    for scheme, rows in json.loads((folder / "schema/version-vectors.json").read_text())["schemes"].items():
        assert all(versions.compare(scheme, a, b) == -1 for row in rows["order"] for a, b in itertools.combinations(row, 2)), scheme


def test_finding_shows_who_said_what(site, web):
    activate(site)
    answer = web.ask()
    assert (answer["state"], answer["id"], answer["component"], answer["otherIds"]) == ("found", "CVE-2021-44228", True, ["GHSA-jfh8-c2jp-5v3q"])
    verdict = answer["verdict"]
    assert (verdict["result"], verdict["headline"], verdict["product"], verdict["version"]) == ("affected", "영향(GitHub)", LOG4J, "2.14.1")
    assert set(verdict["fixed"]) == {"2.15.0 (GitHub)", "2.12.2 (GitHub)", "2.3.1 (GitHub)"}
    assert "KISA" in verdict["unusedBy"] and verdict["unused"] == 4  # KISA names a product by rule, which decides nothing
    # KISA's words stay apart from every other source's.
    assert answer["kisaFixed"] == ["cpe:2.3:a:apache:log4j (Apache Log4j): 2.15.0 이상 (KISA) [이름을 규칙으로 이음]"]
    assert [(notice["id"], notice["versions"]) for notice in answer["notices"]] == [("KISA-B0000133-1", [])]
    assert answer["severity"].endswith("— CNA") and answer["severity"].startswith("CVSS 3.1 10.0")
    assert [item["kind"] for item in answer["assessments"]].count("cvss") == 2
    assert any("Known" in item["text"] for item in answer["assessments"] if item["kind"] == "exploit_catalog")
    groups = {group["who"]: group for group in answer["statements"]}
    assert list(groups)[0] == "CNA" and list(groups)[-1] == "KISA" and groups["KISA"]["kisa"]
    assert groups["GitHub"]["rows"][0]["own"] and groups["GitHub"]["rows"][0]["record"].startswith("ghsa:GHSA-jfh8")
    assert {row["rule"] for row in groups["CNA"]["rows"]} == {None}  # copied, not parsed
    both = next(link for link in answer["links"] if link["url"] == "https://example.com/both")
    assert both["kinds"] == ["exploit", "help"] and both["href"] == both["url"]
    assert any("10.0" in issue and "9.7" in issue for issue in answer["issues"])
    assert {source["id"] for source in answer["sources"]} >= {"cvelist", "nvd", "ghsa", "kisa", "kev", "epss"}
    assert web.ask(component=f"{LOG4J}@2.15.0")["verdict"]["headline"] == "영향 없음(GitHub)"


def test_finding_without_usable_purl_or_version_gets_no_verdict(site, web):
    activate(site)
    answer = web.ask(component="log4j-core")
    assert (answer["component"], answer["verdict"], answer["state"]) == (False, None, "found")
    verdict = web.ask(component=LOG4J)["verdict"]
    assert verdict["result"] is None and "버전이 없어 판정하지 않고 원문 범위만 표시" in verdict["notes"]


def test_debian_source_package_is_known_only_from_syft(site, web, setup):
    db, _, run, _ = setup
    activate(site)
    finding = dict(canonicalId="CVE-2026-2001", id="CVE-2026-2001", component="pkg:deb/debian/xorg-server@2:21.1.7-3?distro=debian-12")
    product = lambda: web.ask(**finding)["verdict"]
    assert "원본 패키지를 알 수 없음" in product()["notes"]
    creators = lambda *names: json.dumps({"creationInfo": {"creators": list(names)}})
    for metadata, known in (({"tools": {"components": [{"name": "koda-sbom"}]}}, True), ({"tools": [{"name": "syft"}]}, True), ({"tools": [{"name": "trivy"}]}, False),
                            ({"properties": [{"name": "koda:spdx:document", "value": creators("Organization: x", "Tool: syft-1.2")}]}, True),
                            ({"properties": [{"name": "koda:spdx:document", "value": creators("Tool: trivy")}]}, False),
                            # Whatever somebody uploads must not break the page.
                            ({"tools": 5}, False), ({"tools": {"components": 5}}, False), ({"properties": [{"name": "koda:spdx:document"}]}, False),
                            *(({"properties": [{"name": "koda:spdx:document", "value": value}]}, False)
                              for value in ("not json", "[]", 5, '{"creationInfo": null}', '{"creationInfo": {"creators": 5}}', "[" * 200_000))):
        run.normalized_bom = {"metadata": metadata}
        db.commit()
        assert ("원본 패키지를 알 수 없음" not in product()["notes"]) == known, metadata


def test_unsafe_text_and_addresses_stay_text(site, web):
    urls = ("javascript:alert(1)", "https://user@example.com/", "https://@example.com/", "https://:@example.com/", "https://example.com/\u202egnp.exe")
    script = "".join(f"INSERT INTO claim SELECT {900 + n}, subject, predicate, object, '{json.dumps({'tags': [], 'url': url}, ensure_ascii=False)}', "
                     "asserter, derivation, record, locator FROM claim WHERE value LIKE '%example.com/both%';" for n, url in enumerate(urls))
    script += "UPDATE claim SET value = '{\"tags\":[\"URL Repurposed\"],\"url\":\"https://logging.apache.org/log4j\"}' WHERE value LIKE '%logging.apache.org/log4j\"%';"
    activate(site, script=script)
    links = {link["url"]: link for link in web.ask()["links"]}
    assert len(links) == 7 and [link["href"] for link in links.values() if link["href"]] == ["https://example.com/both"]
    assert links["https://logging.apache.org/log4j"]["notes"] == ["주소가 다른 용도로 바뀜"]
    title = web.ask(id="CVE-2026-13149", canonicalId="CVE-2026-13149")["title"]
    assert title.startswith("brace") and title.isprintable()


def test_kisa_versions_without_a_cve_are_listed_under_their_notice(site, web):
    activate(site)
    answer = web.ask(id="CVE-2026-13149", canonicalId="CVE-2026-13149")
    notices = {notice["id"]: notice for notice in answer["notices"]}
    assert set(notices) == {"KISA-B0000302-4", "KISA-B0000302-3"} and answer["kisaFixed"] == []
    versions = notices["KISA-B0000302-4"]["versions"]
    assert len(versions) == 2 and all(text.startswith("해결 버전 ") and text.endswith("(KISA)") for text in versions), versions
    assert notices["KISA-B0000302-4"]["notes"] == ["KISA 공지에서 언급"]
    affected = web.ask(id="CVE-2026-1002", canonicalId="CVE-2026-1002")["notices"][0]["versions"]
    assert len(affected) == 1 and "영향" in affected[0] and affected[0].endswith("(KISA)"), affected


def test_withdrawn_and_missing_ids_are_not_called_safe(site, web):
    activate(site)
    answer = web.ask(id="CVE-2026-1002", canonicalId="CVE-2026-1002")
    assert answer["withdrawn"][0].startswith("철회됨 CVE-2026-1002: 2026-02-01") and answer["replacedBy"] == ["CVE-2021-44228 (CVE Program)"]
    assert answer["verdict"]["result"] != "unaffected"
    missing = web.ask(id="CVE-1999-99999", canonicalId="CVE-1999-99999")
    assert (missing["state"], missing["id"], missing["asked"]) == ("missing", "CVE-1999-99999", "CVE-1999-99999")
    # Another CVE is another vulnerability, whatever the scanner calls it.
    assert web.ask(id="CVE-1999-99999", canonicalId="CVE-1999-99999", aliases=["CVE-2021-44228"])["state"] == "missing"
    # Another number of the same finding is tried, in whatever case the scanner wrote it.
    other = web.ask(id="CVE-1999-99999", canonicalId="CVE-1999-99999", aliases=["ghsa-JFH8-c2jp-5v3q"])
    assert (other["state"], other["asked"], other["id"], other["otherIds"]) == ("found", "CVE-1999-99999", "GHSA-jfh8-c2jp-5v3q", ["CVE-2021-44228"])


def test_words_that_could_mislead(site, web):
    cve = "(SELECT entity FROM identifier WHERE value = 'CVE-2021-44228')"
    long = json.dumps([{"status": "affected", "kind": "exact", "scheme": "unknown", "parseStatus": "ok", "version": f"0.{n}", "raw": "", "start": None, "upper": None}
                       for n in range(25)])
    activate(site, script=f"""
        INSERT INTO claim(n, subject, predicate, object, record, locator, asserter, derivation, value) SELECT 900, {cve}, 'withdrawn', NULL, n, '["/withdrawn"]', 'github',
            'verbatim', '{{"at":"2026-01-01","reason":null}}' FROM record WHERE id LIKE 'ghsa:GHSA-jfh8%';
        UPDATE claim SET subject = (SELECT n FROM entity WHERE id = 'adv:KISA-B0000133-1') WHERE predicate = 'fixed_in' AND asserter = 'kisa' AND subject = {cve};
        UPDATE claim SET value = json_set(value, '$.intervals', json('{long}')) WHERE asserter LIKE 'cna:%' AND predicate = 'product_status' AND subject = {cve};
        INSERT INTO claim(n, subject, predicate, object, record, locator, asserter, derivation, value) SELECT 901, subject, predicate, object, record, '["/second"]', asserter,
            derivation, json_set(value, '$.baseScore', '4.0', '$.vector', 'other') FROM claim WHERE asserter LIKE 'cna:%' AND predicate = 'hasAssessment' AND subject = {cve}
            AND json_extract(value, '$.kind') = 'cvss';""")
    answer = web.ask()
    # GitHub took back one advisory, nobody took back the CVE.
    assert answer["withdrawn"] == ["GitHub의 GHSA-jfh8-c2jp-5v3q 기록만 철회됨(CVE-2021-44228의 철회는 아님): 2026-01-01, 이유 적히지 않음"]
    # KISA gave the version for a notice on several CVEs.
    assert answer["kisaFixed"][0].endswith("(KISA) [이름을 규칙으로 이음] [KISA-B0000133-1 공지에 어느 CVE의 것인지 적히지 않음]")
    kisa = next(group for group in answer["statements"] if group["kisa"])["rows"]
    assert [row["mark"] for row in kisa if row["kind"] == "fixed"] == ["[KISA-B0000133-1 공지에 어느 CVE의 것인지 적히지 않음]"]
    # Of two scores the line on top is the higher one.
    assert answer["severity"].startswith("CVSS 3.1 10.0") and sum("— CNA" in item["text"] for item in answer["assessments"] if item["kind"] == "cvss") == 2
    # What is cut short can be read in full.
    row = next(group for group in answer["statements"] if group["who"] == "CNA")["rows"][0]
    assert "… 구간 5개 줄임" in row["text"] and row["full"].count("영향") >= 25 and "줄임" not in row["full"]
    # A statement with the same name that says otherwise stands next to the verdict.
    verdict = web.ask(id="CVE-2026-13149", canonicalId="CVE-2026-13149", component="pkg:npm/brace-expansion@2.1.7")["verdict"]
    assert verdict["headline"] == "영향 없음(GitHub)"
    assert verdict["sameName"] == [[], ["CNA juliangruber / brace-expansion (이름만 있음) 5.0.6 이하 영향"]]


def test_connection_is_given_back_before_the_release_is_read(site, web, setup, monkeypatch):
    db, *_ = setup
    activate(site)
    held = []
    monkeypatch.setattr(knowledge_evidence, "open_build", lambda settings: held.append(db.in_transaction()))
    web.ask()
    web.get("/api/v1/vulnerability-evidence/CVE-2021-44228")
    assert held == [False, False]


def test_old_build_hides_unaffected_and_other_comparator_judges_nothing(site, web, monkeypatch):
    activate(site, age=timedelta(days=31))
    answer = web.ask(component=f"{LOG4J}@2.15.0")
    assert answer["build"]["old"] and answer["verdict"]["result"] is None and "영향 없음(" not in answer["verdict"]["headline"]
    monkeypatch.setattr(versions, "COMPARATOR_VERSION", "0.0")
    verdict = web.ask()["verdict"]
    assert verdict["result"] is None and "비교기가 빌드와 달라 판정하지 않고 원문 범위만 표시" in verdict["notes"]


def test_no_release_and_damaged_release(site, web, caplog):
    assert web.ask() == {"state": "empty", "component": True}
    activate(site)
    database = next((site.root / "releases-knowledge").glob("*/knowledge.db"))
    database.chmod(0o600)
    database.write_bytes(database.read_bytes() + b"x")
    assert web.ask() == {"state": "unavailable", "component": True}  # the reason is for the log and the administrator
    assert "Knowledge data cannot be read" in caplog.text


def test_file_that_changes_while_it_is_opened_is_refused(site, monkeypatch):
    activate(site)
    opened = []

    class Swapped(kq.Build):
        def __init__(self, folder, **options):
            super().__init__(folder, **options)
            opened.append(self)
            copied = (folder / "knowledge.db").read_bytes()
            (folder / "knowledge.db").unlink()
            (folder / "knowledge.db").write_bytes(copied)  # same content, another file

    monkeypatch.setattr(knowledge_updates, "Build", Swapped)
    with pytest.raises(ValueError, match="바뀌었습니다"):
        knowledge_updates.open_build(get_settings())
    with pytest.raises(sqlite3.ProgrammingError):  # and it is closed
        opened[0].db.execute("SELECT 1")


def test_who_may_ask_and_for_what(site, web, setup):
    db, _, _, revision = setup
    activate(site)
    path = "/api/v1/sbom-runs/run/findings/{}/evidence?analysisId={}"
    for index, analysis in ((1, "revision"), (-1, "revision"), (0, "other")):
        assert web.get(path.format(index, analysis)).status_code == 404
    revision.findings = [{"id": "KPVE-1", "sourceKind": "private_vulnerability", "source": "KODA_PRIVATE", "privateAdvisoryId": "p"}]
    db.commit()
    assert web.get(path.format(0, "revision")).status_code == 422
    catalog = web.get("/api/v1/vulnerability-evidence/cve-2021-44228").json()
    assert (catalog["state"], catalog["verdict"], "component" in catalog) == ("found", None, False)
    for wrong in ("log4j", "CVE-2021-44228'", "A" * 60 + "-12345", "CVE-2021-44228?purl=npm/x"):
        assert web.get(f"/api/v1/vulnerability-evidence/{wrong}").status_code == 422, wrong
    web.cookies.clear()
    assert web.get(path.format(0, "revision")).status_code == 401
    assert web.get("/api/v1/vulnerability-evidence/CVE-2021-44228").status_code == 401


def test_reader_of_another_environment_is_refused(site, web, setup):
    from koda_tracker.environment_admin_models import EnvironmentAdministrator
    db, *_ = setup
    path = "/api/v1/sbom-runs/run/findings/0/evidence?analysisId=revision"
    db.get(User, "u").role = Role.VIEWER
    db.commit()
    assert web.get(path).status_code == 200  # a viewer of this environment
    db.query(EnvironmentAdministrator).delete()
    db.commit()
    assert web.get(path).status_code == 404
