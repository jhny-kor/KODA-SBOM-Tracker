"""Connected-host collector for KISA boho.or.kr advisories. The Tracker runtime never invokes it.

Board list pages are walked (RSS only carries the latest ten notices). Each notice
body is kept verbatim in one JSON snapshot per board; offline_intelligence.py
derives CVEs and tables from it, so the archive validator can recompute them.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

SCRIPT_DIR = Path(__file__).resolve().parent
BASE = "https://www.boho.or.kr"
# Notices are sometimes amended, so recent bodies are refetched instead of cached.
REFRESH_DAYS = 90
MAX_PAGES = 1000
MAX_PAGE_BYTES = 8 * 1024 * 1024


def _parser():
    module = next((candidate for candidate in (
        SCRIPT_DIR.parent / "apps/api/koda_tracker/offline_intelligence.py",
        SCRIPT_DIR / "offline_intelligence.py",
    ) if candidate.is_file()), None)
    if module is None:
        raise RuntimeError("offline intelligence parser is missing from this distribution")
    spec = importlib.util.spec_from_file_location("offline_intelligence", module)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def fetch(url: str) -> str:
    for attempt in range(3):
        try:
            request = Request(url, headers={"User-Agent": "KODA-SBOM-Tracker vulnerability collector"})
            with urlopen(request, timeout=30) as response:
                final = urlsplit(response.geturl())
                if final.scheme != "https" or final.hostname != "www.boho.or.kr":
                    raise ValueError(f"unexpected KISA redirect: {response.geturl()}")
                raw = response.read(MAX_PAGE_BYTES + 1)
            if len(raw) > MAX_PAGE_BYTES:
                raise ValueError("KISA page exceeds size limit")
            return raw.decode("utf-8")
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def list_rows(html: str) -> list[tuple[str, str, str]]:
    """(nttId, posted date, title) for each notice row; the posted date is the row's last date."""
    rows = []
    for row in re.findall(r"<tr>(.*?)</tr>", html, re.DOTALL):
        identifier = re.search(r"nttId=(\d+)\"", row)
        days = re.findall(r"\d{4}-\d{2}-\d{2}", row)
        link = re.search(r"<a [^>]*>(.*?)</a>", row, re.DOTALL)
        if identifier and days and link:
            rows.append((identifier.group(1), days[-1], " ".join(re.sub(r"<[^>]+>", " ", link.group(1)).split())))
    return rows


def list_total(html: str) -> int:
    match = re.search(r"총 게시물\s*<strong>\s*([\d,]+)\s*</strong>", html)
    if match is None:
        raise ValueError("KISA list total not found")
    return int(match.group(1).replace(",", ""))


def body_html(html: str, identifier: str) -> str:
    # A missing notice also answers HTTP 200, with an empty page skeleton and nttId 0.
    if re.search(rf'<input\b[^>]*\bname="nttId"[^>]*\bvalue="{identifier}"', html) is None:
        raise ValueError(f"KISA notice {identifier} is missing")
    # The body is followed by an inline SNS-share script and the prev/next navigation.
    match = re.search(r'<div class="content_html">(.*?)(?=<script|<nav|<!-- 이전)', html, re.DOTALL)
    if match is None:
        raise ValueError("KISA notice body not found")
    return match.group(1).strip()


def crawl_board(board: str, cache: Path, *, boards, get=fetch, delay=0.5, today=None, log=print) -> dict:
    name, menu = boards[board]
    today = today or datetime.now(UTC).date()
    refresh = (today - timedelta(days=REFRESH_DAYS)).isoformat()
    folder = cache / board
    index_file = folder / "index.json"
    # The previous run's complete list lets this run stop at the first page of
    # already-known old notices instead of walking every list page again.
    try:
        saved = json.loads(index_file.read_text(encoding="utf-8"))["notices"]
        known = [notice for notice in saved if (folder / f"{notice['nttId']}.html").is_file()]
        # A lost body file means the whole list is walked again to find that notice.
        known_ids = {notice["nttId"] for notice in known} if len(known) == len(saved) else set()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        known, known_ids = [], set()
    notices, seen = [], set()
    for page in range(1, MAX_PAGES + 1):
        rows, html = [], get(f"{BASE}/kr/bbs/list.do?bbsId={board}&menuNo={menu}&pageIndex={page}")
        if page == 1:
            total = list_total(html)
        for row in list_rows(html):
            if row[0] not in seen:  # pinned notices repeat on every page, and once more on page 1
                seen.add(row[0])
                rows.append(row)
        if not rows:  # Past the last page only pinned notices (already seen) remain.
            if len(notices) < total:
                raise ValueError(f"KISA {name} lists {total} notices but only {len(notices)} were found")
            break
        notices.extend({"nttId": identifier, "noticeDate": day, "title": title} for identifier, day, title in rows)
        # A saved list that is short of the board's total is incomplete, so the walk goes on.
        # ponytail: a gap hidden by as many deleted notices is only found after the index is removed
        if known_ids and all(identifier in known_ids and day < refresh for identifier, day, _ in rows) and len(seen | known_ids) >= total:
            log(f"KISA {name}: new notices end at list page {page}; older ones come from the saved list", flush=True)
            break
        time.sleep(delay)
    else:
        raise ValueError(f"KISA {name} list exceeds {MAX_PAGES} pages")
    folder.mkdir(parents=True, exist_ok=True)
    # Notices KISA removed from the board keep their saved body.
    notices.extend({key: notice[key] for key in ("nttId", "noticeDate", "title")} for notice in known
                   if notice["nttId"] not in seen)
    for count, notice in enumerate(notices, 1):
        cached = folder / f"{notice['nttId']}.html"
        if cached.is_file() and (notice["noticeDate"] < refresh or notice["nttId"] not in seen):
            notice["bodyHtml"] = cached.read_text(encoding="utf-8")
            continue
        notice["bodyHtml"] = body_html(get(f"{BASE}/kr/bbs/view.do?bbsId={board}&menuNo={menu}&nttId={notice['nttId']}"), notice["nttId"])
        cached.write_text(notice["bodyHtml"], encoding="utf-8")
        if count % 100 == 0:
            log(f"KISA {name}: {count}/{len(notices)} notices", flush=True)
        time.sleep(delay)
    pending = index_file.with_name(".index.json.part")
    pending.write_text(json.dumps({"notices": [{key: notice[key] for key in ("nttId", "noticeDate", "title")}
                                               for notice in notices]}, ensure_ascii=False), encoding="utf-8")
    pending.replace(index_file)
    return {"format": "koda-kisa-boho-v1", "board": board, "boardName": name, "notices": notices}


def add_kisa(vuln_data: Path, cache: Path, *, get=fetch, delay=0.5, now=None, log=print) -> int:
    """Add the kisa dataset to vuln_data/intelligence.json; returns the CVE notice count."""
    parser = _parser()
    now = now or datetime.now(UTC)
    index = vuln_data / "intelligence.json"
    document = parser._json(index.read_bytes()) if index.is_file() else {"format": parser.FORMAT, "createdAt": now.isoformat(), "datasets": {}}
    (vuln_data / "intelligence-sources").mkdir(parents=True, exist_ok=True)
    dataset, written = {"sources": [], "records": []}, []
    try:
        for board, (name, menu) in parser.KISA_BOARDS.items():
            snapshot = crawl_board(board, cache, boards=parser.KISA_BOARDS, get=get, delay=delay, today=now.date(), log=log)
            raw = json.dumps(snapshot, ensure_ascii=False, sort_keys=True).encode()
            source_file = f"intelligence-sources/{hashlib.sha256(raw).hexdigest()}.json"
            target = vuln_data / source_file
            if not target.exists():
                target.write_bytes(raw)
                written.append(target)
            source = {"id": f"kisa-{board}", "sourceUrl": f"{BASE}/kr/bbs/list.do?bbsId={board}&menuNo={menu}",
                      "fetchedAt": now.isoformat(), "dataDate": now.date().isoformat(), "sourceFile": source_file}
            normalized = parser.normalize_source("kisa", raw, source)
            dataset["sources"].extend(normalized["sources"])
            dataset["records"].extend(normalized["records"])
            log(f"KISA {name}: {len(snapshot['notices'])} notices, {len(normalized['records'])} with CVEs", flush=True)
        document["datasets"]["kisa"] = dataset
        parser.validate_document(document, vuln_data)
        pending = index.with_name(".intelligence.json.kisa")
        pending.write_text(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        pending.replace(index)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return len(dataset["records"])
