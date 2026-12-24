"""Search in the active knowledge release: by number, package, product or name.

One box, as in the lookup command of koda-vuln-data, whose code (``knowledge_query.py``) does the searching.  What one
vulnerability is about is not repeated here: a row opens the evidence (``knowledge_evidence.py``).  A KISA notice is found
even if it names no CVE and no product, and the notices found are always listed in full.
"""
from __future__ import annotations

import re
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query

from . import knowledge_query as kq
from . import knowledge_versions as versions
from .config import Settings, get_settings
from .cve_catalog_api import _reader
from .db import get_db
from .knowledge_evidence import no_store, notice_rows, printable, read_build, target_notes, verdict

router = APIRouter(prefix="/api/v1", tags=["knowledge-search"])
JUDGED, NAMES = 500, 200  # vulnerabilities of a package judged at once, names listed of each kind
ORDER = {"affected": 0, "unknown": 1, "unaffected": 2, None: 3}
KISA_CVES = """
SELECT s.id AS notice, o.id AS cve, max(c.predicate = 'describes') AS about FROM entity s JOIN claim c ON c.subject = s.n AND c.predicate IN ('describes', 'mentions')
JOIN entity o ON o.n = c.object WHERE s.id GLOB 'adv:KISA-*' AND o.id GLOB 'vuln:CVE-*' GROUP BY s.id, o.id ORDER BY about DESC, o.id
"""


def _newest(identifiers) -> list[str]:
    """CVEs before other numbers, each with the newest first."""
    return sorted(identifiers, key=lambda number: (number.startswith("CVE-"), [int(part) for part in re.findall(r"\d+", number)]), reverse=True)


def _package_row(build: kq.Build, judged: dict, evaluated: bool) -> dict:
    found = verdict(build, judged)
    gone = dict.fromkeys(f"{kq.GONE.get(claim['state'], '철회됨')}: {kq.who(claim['asserter'])} {claim['record_id']}" for claim in judged["gone"] + judged["withdrawn"])
    alerts = dict.fromkeys(f"알림: {claim['value']['type']} — {kq.who(claim['asserter'])}{kq.mark(claim)}" for claim in judged["informational"])
    return {**found, "id": judged["id"], "title": judged["label"],
            "notes": [*(["CVE가 적히지 않은 권고"] if judged["id"].startswith("DSA-") else []), *found["notes"], *gone, *alerts],
            "ranges": [] if evaluated else list(dict.fromkeys(f"{kq.who(claim['asserter'])}: {kq.range_text(claim['value'])}" for claim in judged["used"])),
            "kisaFixed": list(dict.fromkeys(kq.fixed_text(claim) + kq.unassigned(build, claim) for claim in judged["kisa"])),
            "notices": notice_rows(judged["notices"])}


def _package(build: kq.Build, purl: str, part: slice) -> dict:
    """The vulnerabilities by verdict, or by number where there are too many to judge them all for one page (Debian's linux has 21,000)."""
    target = versions.component(purl)
    found = kq.by_package(build, purl, pick=lambda numbers: _newest(numbers) if len(numbers) <= JUDGED else _newest(numbers)[part])
    rows, by_verdict = found["vulnerabilities"], found["total"] <= JUDGED
    place = {number: position for position, number in enumerate(_newest(row["id"] for row in rows))}
    rows.sort(key=lambda row: (ORDER[row["result"]] if by_verdict else 0, place[row["id"]]))
    counts = Counter(row["result"] or "none" for row in rows)
    return {"purl": purl, "product": found["product"].removeprefix("purl:"), "version": found["version"], "notes": target_notes(build, target),
            "byVerdict": by_verdict, "counts": counts if by_verdict and found["evaluated"] else {}, "total": found["total"],
            "rows": [_package_row(build, row, found["evaluated"]) for row in (rows[part] if by_verdict else rows)],
            "name": min(kq.product_names(target.product), key=len), "sameNameRecords": found["same_name_records"], "quarantinedRecords": found["quarantined_records"]}


def _subject(build: kq.Build, subject: dict) -> dict:
    claims = sorted((claim for claim in subject["claims"] if claim["predicate"] != "hasNotice"), key=kq.rank)
    lines = [list(dict.fromkeys(kq.statement_text(claim) + kq.unassigned(build, claim) for claim in claims if (claim["asserter"] == "kisa") == kisa)) for kisa in (True, False)]
    return {"id": subject["id"], "title": kq.label_of(build, subject["id"]) or subject["notices"].get(subject["id"], {}).get("title"),
            "lines": lines, "notices": notice_rows(subject["notices"]), "unread": subject["unread"]}


def _content(build: kq.Build, found: dict, part: slice) -> dict:
    """The vulnerabilities and KISA notices of what was found."""
    product, subjects = found.get("product"), found["subjects"]
    if subjects and product:  # a product of the mapping table comes whole
        by = {subject["id"]: subject for subject in subjects}
        subjects = [by[number] for number in _newest(by)[part]]
    return {"product": product and {key: product[key] for key in ("id", "name", "reviewed", "ids")},
            "rows": None if subjects is None else [_subject(build, subject) for subject in subjects],
            "total": found.get("total", 0), "notices": notice_rows(found["notices"])}


def _product(build: kq.Build, text: str, part: slice) -> dict:
    found = kq.by_product(build, text, pick=lambda numbers: _newest(numbers)[part])
    return {**_content(build, found, part), "productId": found["product_id"], "versionIgnored": found["version_ignored"],
            "name": min(kq.product_names(found["product_id"]), key=len, default="").replace("_", " "), "sameNameRecords": found.get("same_name_records", 0), "quarantinedRecords": found["quarantined_records"]}


def _name(build: kq.Build, text: str, vendor: str | None, part: slice) -> dict:
    found = kq.by_name(build, text, vendor, pick=lambda numbers: _newest(numbers)[part], limit=NAMES)
    said = lambda row: " / ".join(filter(None, (row["vendor"], row["name"])))
    exact, linked = found.get("exact"), {}
    for row in found["linked"]:
        linked.setdefault(row["entity_id"].removeprefix("purl:"), []).append(row["name"])
    more = lambda rows: rows[0]["total"] - len(rows) if rows else 0
    return {**_content(build, found, part), "exact": exact and (exact["entity_id"].removeprefix("purl:") if "entity_id" in exact else said(exact)),
            "linked": [{"id": number, "names": names} for number, names in sorted(linked.items(), key=lambda item: not item[0].startswith("product:"))],
            "linkedMore": more(found["linked"]), "namedMore": more(found["named"]),
            "named": [{"text": said(row), "records": row["records"]} for row in found["named"]],
            # As the data has them, even with a character that cannot be printed: they are sent back to pick that product.
            "picks": [[row["name"], row["vendor"]] for row in found["named"]]}


def search(build: kq.Build, text: str, vendor: str | None, page: int, size: int) -> dict:
    try:
        kind, value = kq.classify(build, text)  # refuses an empty name
        if vendor is not None:
            kind, value = "name", text
    except kq.Refused as error:
        return {"state": "refused", "reason": kq.safe(str(error))}
    part = slice((page - 1) * size, page * size)
    found = {"id": lambda: {"id": value}, "package": lambda: _package(build, value, part), "product": lambda: _product(build, value, part),
             "name": lambda: _name(build, value, vendor, part)}[kind]()
    picks = {"picks": found.pop("picks")} if "picks" in found else {}
    return {"state": "found", "kind": kind, **printable({"input": text, **found}), **picks}


@router.get("/knowledge-search")
def knowledge_search(q: str = Query(min_length=1, max_length=2048), vendor: str | None = Query(None, max_length=2048), page: int = Query(1, ge=1, le=100_000),
                     size: int = Query(25, ge=1, le=100), db=Depends(get_db), _=Depends(_reader)):
    """``vendor``: picks one of the products that the sources only name.  ``q`` is then its name, as the list of names gave both."""
    db.rollback()  # gives the connection back before a long read, as for the evidence
    answer = read_build(get_settings(), lambda build: search(build, q, vendor, page, size))
    if answer["state"] == "refused":
        raise HTTPException(422, answer["reason"])
    return no_store(answer)


def _pairs(rows: list[tuple[list, list]]) -> list[dict]:
    """The affected and the fixed versions of one product, which the notice may give in several rows of its table: one line for each fixed version.

    Where a cell spans rows the data does not tell every pair.  Then all stand on one line, and it says so."""
    line = lambda affected, fixed, **more: {"affected": ", ".join(dict.fromkeys(affected)), "fixed": ", ".join(dict.fromkeys(fixed))} | more
    if len({(bool(affected), bool(fixed)) for affected, fixed in rows}) == 1:
        by: dict = {}
        for affected, fixed in rows:
            by.setdefault(tuple(fixed), []).extend(affected)
        return [line(affected, fixed) for fixed, affected in by.items()]
    whole = [[text for row in rows for text in row[side]] for side in (0, 1)]
    return [line(*whole, **({"note": "영향과 해결의 짝은 원문에서 확인"} if max(len(set(texts)) for texts in whole) > 1 else {}))]


def _notice_item(build: kq.Build, number: str, notice: dict, cves: list[dict]) -> dict:
    products: dict = {}
    found = kq.by_id(build, number)
    for claim in found["claims"]:
        if claim["asserter"] == "kisa" and claim["predicate"] in ("product_status", "fixed_in"):
            cve = claim["subject"].partition(":")[2] if claim["subject"].startswith("vuln:CVE-") else ""
            product = claim["value"]["product"] or {}
            name = "; ".join([" / ".join(product[key] for key in ("vendor", "name") if product.get(key)) or "원문에 제품 표기 없음", *kq.beside(claim["value"])])
            # The last row that one of its cells starts in: the others span rows.
            place = max(tuple(map(int, re.findall(r"\d+", cell)))[:2] for cell in claim["locator"])
            affected, fixed = products.setdefault((cve, name), {}).setdefault(place, ([], []))
            if claim["predicate"] == "fixed_in":
                fixed.append(claim["value"]["raw"])
            else:
                affected += [str(interval["raw"]) for interval in claim["value"]["intervals"]]
    unread = any(issue["kind"] == "lint" and issue["predicate"] == "product_status" and issue["subject"] == f"adv:{number}" for issue in found["issues"])
    board, _, ntt = number.removeprefix("KISA-").partition("-")
    row, = notice_rows({number: notice})
    return {"board": board, "nttId": ntt, "title": row["title"], "noticeDate": row["posted"], "url": row["href"],
            "notes": [*row["notes"], *(["표에 읽지 못한 칸이 있음, 원문에서 확인"] if unread else [])],
            "cves": [row["cve"].partition(":")[2] for row in cves], "mentioned": [row["cve"].partition(":")[2] for row in cves if not row["about"]],
            "products": [{"cve": cve, "product": name} | line for (cve, name), rows in products.items() for line in _pairs([rows[place] for place in sorted(rows)])]}


def kisa_notices(settings: Settings, text: str, board: str, known: list[tuple], start: int, size: int) -> dict:
    """One page of the KISA notices that match, joined with ``known``: the (date, board, number) of those that the reference data already gave.

    The reference data has only notices with a CVE.  ``rows`` holds ``(board, number)`` for one of ``known`` and the notice itself for every other one."""
    def answer(build):
        key = versions.name_key(text)
        cves: dict = {}
        for row in build.run(KISA_CVES):
            cves.setdefault(row["notice"], []).append(row)
        everything = {claim["subject"]: claim for claim in kq.spelled(build, "")}
        matched = {claim["subject"] for claim in kq.spelled(build, key)} if key else set(everything)
        found = {number: claim for number, claim in everything.items() if number.startswith(f"adv:KISA-{board}") and (
            number in matched or any(key in row["cve"].partition(":")[2].lower() for row in cves.get(number, ())))}
        old = {(place, ntt) for _, place, ntt in known}
        rows = [*known, *((claim["value"]["posted"], *number.removeprefix("adv:KISA-").split("-"), number) for number, claim in found.items()
                          if tuple(number.removeprefix("adv:KISA-").split("-")) not in old)]
        rows.sort(key=lambda row: (row[0], int(row[2])), reverse=True)
        shown = kq.written([found[row[3]] for row in rows[start:start + size] if len(row) == 4])
        source = next(source for source in build.manifest["sources"] if source["id"] == "kisa")
        return {"state": "found", "total": len(rows), "count": len(everything), "withoutCve": len(everything) - len(cves), "dataDate": source["data_date"],
                "stale": "kisa" in build.stale, "rows": [
                    (row[1], row[2]) if len(row) == 3 else printable(_notice_item(build, row[3][4:], shown[row[3][4:]], cves.get(row[3], []))) for row in rows[start:start + size]]}
    return read_build(settings, answer)
