"""Search in the active knowledge release, and the KISA notices that only it has."""
from __future__ import annotations

import sqlite3
from datetime import timedelta
from urllib.parse import quote

import pytest
from test_knowledge_evidence import LOG4J, activate, web
from test_knowledge_updates import keys, site
from test_ssvc import setup

from koda_tracker import knowledge_search, offline_intelligence_api

HANCOM = "KISA-B0000133-2"  # a notice without a CVE


@pytest.fixture
def ask(web):
    web.app.include_router(knowledge_search.router)
    web.app.include_router(offline_intelligence_api.router)

    def ask(q, status=200, **more):
        response = web.get("/api/v1/knowledge-search", params={"q": q, **more})
        assert response.status_code == status, response.text
        assert status != 200 or response.headers["cache-control"] == "no-store"
        return response.json()
    return ask


def test_a_notice_without_a_cve_is_found_by_a_word_of_its_title(site, ask, web):
    activate(site)
    for text in ("한컴", "한컴 오피스", "2022"):  # part of a name, other spaces, only in the product table
        found = ask(text)
        assert (found["kind"], [notice["id"] for notice in found["notices"]]) == ("name", [HANCOM]), text
        assert found["notices"][0]["href"].startswith("https://")
    evidence = web.get(f"/api/v1/vulnerability-evidence/{HANCOM.lower()}").json()
    assert (evidence["state"], evidence["id"], evidence["kind"], evidence["covers"]) == ("found", HANCOM, "advisory", {"describes": [], "mentions": []})
    assert "한컴오피스" in evidence["title"] and evidence["kisaFixed"][0].endswith("(KISA)")
    several = web.get("/api/v1/vulnerability-evidence/KISA-B0000133-1").json()
    assert "CVE-2021-44228" in several["covers"]["describes"] + several["covers"]["mentions"]


def test_one_name_gives_its_content_and_an_ambiguous_one_the_names(site, ask):
    activate(site)
    found = ask("한컴오피스 2022")
    assert (found["exact"], found["total"], [row["id"] for row in found["rows"]]) == ("한컴오피스 2022", 1, [HANCOM])
    assert any("12.0.0.2 (KISA)" in line for line in found["rows"][0]["lines"][0]) and found["rows"][0]["title"].startswith("한컴오피스")
    assert ask("log4j")["exact"] == "cpe:2.3:a:apache:log4j"
    found = ask("Apache Log4j")
    assert found["rows"] is None and found["exact"] is None and found["linked"] and found["named"]
    # Each name picked from the list gives the content of that product, as the data spells name and vendor.
    for (name, vendor), shown in zip(found["picks"], found["named"], strict=True):
        picked = ask(name, vendor=vendor)
        assert picked["exact"] == shown["text"] and picked["total"] >= 1, shown
    assert ask("apache log4j", vendor="nobody")["rows"] is None
    cpe = next(item["id"] for item in found["linked"] if item["id"].startswith("cpe:"))
    product = ask(cpe)
    assert (product["kind"], product["productId"], [row["id"] for row in product["rows"]]) == ("product", cpe, ["CVE-2021-44228"])
    lines = product["rows"][0]["lines"]
    assert all("KISA" in line for line in lines[0]) and lines[0] and not any("KISA" in line for line in lines[1])


def test_package_is_judged_by_source_and_worst_first(site, ask, web, monkeypatch):
    activate(site)
    purl = f"{LOG4J}@2.14.1"
    found = ask(purl)
    row = found["rows"][0]
    assert (found["kind"], found["product"], found["version"], found["byVerdict"], found["counts"]) == ("package", LOG4J, "2.14.1", True, {"affected": 1})
    assert (row["id"], row["headline"], row["ranges"]) == ("CVE-2021-44228", "영향(GitHub)", [])
    assert row["kisaFixed"] == ["cpe:2.3:a:apache:log4j (Apache Log4j): 2.15.0 이상 (KISA) [이름을 규칙으로 이음]"]
    assert [notice["id"] for notice in row["notices"]] == ["KISA-B0000133-1"]
    # The row opens the evidence for the same component, and that says the same.
    evidence = web.get("/api/v1/vulnerability-evidence/CVE-2021-44228", params={"purl": purl}).json()
    assert (evidence["verdict"]["headline"], evidence["verdict"]["version"]) == (row["headline"], "2.14.1")
    assert web.get("/api/v1/vulnerability-evidence/CVE-2021-44228", params={"purl": "pkg:x"}).status_code == 422
    found = ask(LOG4J)  # without a version nothing is judged
    assert found["notes"] == ["버전이 없어 판정하지 않고 원문 범위만 표시"] and found["counts"] == {}
    assert found["rows"][0]["result"] is None and any(text.startswith("GitHub: ") for text in found["rows"][0]["ranges"])
    # Too many to judge at once: the newest numbers first, each page judged when it is asked for.
    monkeypatch.setattr(knowledge_search, "JUDGED", 0)
    found = ask(purl, size=1)
    assert (found["byVerdict"], found["counts"], found["total"], found["rows"][0]["headline"]) == (False, {}, 1, "영향(GitHub)")
    assert ask(purl, size=1, page=2)["rows"] == []


def test_pages_hold_every_row_once(site, ask):
    many = "".join(f"INSERT INTO entity(n, id, kind, granularity) VALUES({900 + n}, 'vuln:CVE-2027-{1000 + n}', 'vulnerability', 'single');"
                   f"INSERT INTO identifier VALUES('CVE-2027-{1000 + n}', {900 + n});"
                   f"INSERT INTO claim SELECT {900 + n}, {900 + n}, predicate, object, value, asserter, derivation, record, locator FROM claim"
                   " WHERE asserter = 'github' AND predicate = 'product_status' AND subject = (SELECT entity FROM identifier WHERE value = 'CVE-2021-44228') LIMIT 1;" for n in range(7))
    activate(site, script=many)
    for text in (LOG4J, f"{LOG4J}@2.14.1"):
        pages = [ask(text, size=3, page=page) for page in (1, 2, 3)]
        assert [page["total"] for page in pages] == [8] * 3
        assert [row["id"] for page in pages for row in page["rows"]] == [*(f"CVE-2027-{n}" for n in range(1006, 999, -1)), "CVE-2021-44228"]


def test_numbers_and_refused_input(site, ask, web):
    activate(site)
    assert ask("ghsa-JFH8-c2jp-5v3q")["id"] == "GHSA-jfh8-c2jp-5v3q" and ask("cve-1999-99999")["id"] == "CVE-1999-99999"
    assert web.get("/api/v1/vulnerability-evidence/CWE-502").json()["kind"] == "weakness"
    for wrong in ("pkg:x", "   ", ""):
        ask(wrong, status=422)
    ask("a", status=422, page=0)
    ask("a" * 2049, status=422)
    assert ask("a" * 2048, vendor="")["rows"] is None  # the longest name in the data
    assert ask(f"{LOG4J}@2.15.0{'-' * 900}1")["rows"][0]["headline"] != "영향(GitHub)"  # too long to compare, and no error
    assert "PURL" in ask("pkg:x", status=422)["detail"]
    ask(" ", status=422, vendor="")
    nothing = ask("'; DROP TABLE claim; --")
    assert (nothing["linked"], nothing["named"], nothing["notices"], nothing["rows"]) == ([], [], [], None)
    missing = ask("cpe:2.3:a:none:none")
    assert (missing["kind"], missing["rows"], missing["total"]) == ("product", None, 0)
    web.cookies.clear()
    ask("log4j", status=401)


def test_states_without_a_readable_release(site, ask, setup, monkeypatch):
    db, *_ = setup
    assert ask("log4j") == {"state": "empty"}
    activate(site, age=timedelta(days=31))
    found = ask(f"{LOG4J}@2.15.0")
    assert found["build"]["old"] and found["rows"][0]["result"] is None and found["counts"] == {"none": 1}  # said, not left out
    assert found["build"]["stale"] == []  # the sources of the sample data are as old as its clock
    held = []

    def broken(settings):
        held.append(db.in_transaction())
        raise sqlite3.OperationalError("interrupted")
    monkeypatch.setattr("koda_tracker.knowledge_evidence.open_build", broken)
    assert ask("log4j") == {"state": "unavailable"} and held == [False]


def test_kisa_screen_gets_the_notices_that_only_the_knowledge_has(site, ask, web, monkeypatch):
    old = {"board": "B0000133", "boardName": "보안공지", "nttId": "1", "title": "Apache 제품 (옛 자료)", "noticeDate": "2026-01-02", "url": "https://www.boho.or.kr/x",
           "cves": ["CVE-2021-44228"], "scores": [], "products": []}
    gone = old | {"nttId": "999", "title": "지식 자료에 없는 Apache 공지", "noticeDate": "2025-01-01"}
    sources = [{"id": "kisa-B0000133", "dataDate": "2026-12-20", "recordCount": 2}]
    monkeypatch.setattr(offline_intelligence_api, "active_reference_document", lambda db, kinds: {"datasets": {"kisa": {"sources": sources, "records": [old, gone]}}})
    kisa = lambda **params: web.get("/api/v1/offline-intelligence/kisa", params=params).json()
    before = kisa()
    assert (before["knowledge"], before["total"]) == ({"state": "empty"}, 2)
    activate(site)
    everything = kisa()
    assert everything["knowledge"]["count"] == 6 and 0 < everything["knowledge"]["withoutCve"] < 6
    rows = {(item["board"], item["nttId"]): item for item in everything["items"]}
    assert everything["total"] == len(everything["items"]) == len(rows) == 7  # six and the one that the knowledge does not have
    assert rows["B0000133", "1"] == old  # what the screen showed before stays
    notice = rows["B0000133", "2"]
    assert (notice["cves"], notice["title"][:5]) == ([], "한컴오피스") and "12.0.0.2" in notice["products"][0]["fixed"]
    dates = [item["noticeDate"] for item in everything["items"]]
    assert dates == sorted(dates, reverse=True)
    # The same notices, whatever the size of a page.
    assert [kisa(size=1, page=page)["items"][0]["nttId"] for page in range(1, 8)] == [item["nttId"] for item in everything["items"]]
    assert [item["nttId"] for item in kisa(q="한컴 오피스")["items"]] == ["2"] and [item["nttId"] for item in kisa(q="apache 제품")["items"]].count("1") == 1
    assert {item["nttId"] for item in kisa(q="cve-2021-44228", board="B0000133")["items"]} == {"1", "999"}
    assert {item["board"] for item in kisa(board="B0000302")["items"]} == {"B0000302"}
    assert kisa(q="vuln")["total"] == 0  # not a word of any notice
    # A word that only the knowledge finds, in another column of the table: the notice still comes with its scores where the reference data has it.
    number, = (notice["id"] for notice in ask("단말")["notices"])
    _, board, ntt = number.split("-")
    assert [(item["board"], item["nttId"], "scores" in item) for item in kisa(q="단말")["items"]] == [(board, ntt, False)]
    sources, records = sources, [old | {"board": board, "nttId": ntt}]
    monkeypatch.setattr(offline_intelligence_api, "active_reference_document", lambda db, kinds: {"datasets": {"kisa": {"sources": sources, "records": records}}})
    assert kisa(q="단말")["items"] == records


def test_versions_of_one_product_in_several_rows_keep_their_pairs():
    pairs = knowledge_search._pairs
    assert pairs([(["10.0.5"], ["108"]), (["5.3.3"], ["108"]), (["5.3.2"], ["109"])]) == [{"affected": "10.0.5, 5.3.3", "fixed": "108"}, {"affected": "5.3.2", "fixed": "109"}]
    assert pairs([(["1"], []), ([], ["2"])]) == [{"affected": "1", "fixed": "2"}]  # cells that span rows, only one pair possible
    assert pairs([(["1"], ["2"]), (["3"], [])]) == [{"affected": "1, 3", "fixed": "2", "note": "영향과 해결의 짝은 원문에서 확인"}]
