"""SBOM processing limits that administrators can change from the web.

The server environment (`TRACKER_MAX_*`) stays the default and the explicit
server override. A web value may go up to the larger of that value and the
maximum recommended for the memory this process can use.
"""
from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException
from sqlalchemy import JSON, DateTime, Integer, String
from sqlalchemy.orm import Mapped, Session, mapped_column

from .config import get_settings
from .db import Base, get_db
from .security import require_admin, require_csrf
from .services import audit

router = APIRouter(prefix="/api/v1/settings/processing-limits", tags=["settings"])

# key: (settings attribute, label, unit)
LIMITS = {
    "maxSbomComponents": ("max_sbom_components", "회차당 구성요소 수", "개"),
    "maxSbomDependencies": ("max_sbom_dependencies", "대용량 문서 의존 관계 항목 수", "개"),
    "maxSbomRelationships": ("max_sbom_relationships", "의존 참조·SPDX 관계 수", "개"),
    "maxSbomSummaryBytes": ("max_sbom_summary_bytes", "대용량 문서 구성요소 요약 크기", "bytes"),
    "maxSbomJsonItems": ("max_sbom_json_items", "일반 JSON 문서 구조 항목 수", "개"),
    "maxScanMatches": ("max_scan_matches", "대용량 문서 취약점 결과 수", "개"),
    "maxScanResultBytes": ("max_scan_result_bytes", "대용량 문서 취약점 결과 크기", "bytes"),
}

# Measured on a real Ubuntu host SBOM (155,591 components, 18.8M dependency
# references): quality evaluation peaked at 2.3 GB, regular JSON parsing used
# ~47 bytes per structural item. Costs below round those up.
# ponytail: linear model from one measured host; recalibrate if hosts with a
# very different component/reference mix run out of memory.
_BASE_BYTES = 200 * 1024**2
_COMPONENT_BYTES = 10 * 1024
_REFERENCE_BYTES = 40
_JSON_ITEM_BYTES = 100
_FINDING_BYTES = 2 * 1024
_SHARE = 0.5  # API, worker, PostgreSQL and the gateway share one host


class ProcessingLimits(Base):
    __tablename__ = "processing_limits"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    values: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_by: Mapped[str] = mapped_column(String(128), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))


_server_defaults: dict[str, int] = {}
_applied: set[str] = set()


def _defaults() -> dict[str, int]:
    settings = get_settings()
    for attr, *_ in LIMITS.values():
        _server_defaults.setdefault(attr, getattr(settings, attr))
    return _server_defaults


def _read_int(path: str) -> int | None:
    try:
        text = Path(path).read_text().strip()
    except OSError:
        return None
    return int(text) if text.isdigit() else None


def available_memory() -> tuple[int, str]:
    """Memory this process may use: the container limit, else physical memory."""
    physical = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        limit = _read_int(path)
        if limit and limit < physical:
            return limit, "container"
    return physical, "host"


def recommended(memory: int) -> dict[str, int]:
    budget = max(int(memory * _SHARE) - _BASE_BYTES, 0)
    components = int(budget * 0.6 // _COMPONENT_BYTES)
    findings = int(budget * 0.2 // _FINDING_BYTES)
    return {
        "max_sbom_components": components,
        "max_sbom_dependencies": components,
        "max_sbom_relationships": int(budget * 0.4 // _REFERENCE_BYTES),
        "max_sbom_summary_bytes": components * 1024,
        "max_sbom_json_items": int(budget // _JSON_ITEM_BYTES),
        "max_scan_matches": findings,
        "max_scan_result_bytes": findings * 512,
    }


def apply_limits(db: Session) -> None:
    """Load web values into this process's settings; call before using limits."""
    settings, defaults = get_settings(), _defaults()
    row = db.get(ProcessingLimits, 1)
    values = row.values if row else {}
    for key, (attr, *_) in LIMITS.items():
        value = values.get(key)
        if isinstance(value, int):
            setattr(settings, attr, value)
            _applied.add(key)
        elif key in _applied:  # web value removed: back to the server value
            setattr(settings, attr, defaults[attr])
            _applied.discard(key)


def _view(db: Session) -> dict:
    memory, source = available_memory()
    advice, defaults = recommended(memory), _defaults()
    row = db.get(ProcessingLimits, 1)
    values = row.values if row else {}
    items = []
    for key, (attr, label, unit) in LIMITS.items():
        items.append({
            "key": key, "label": label, "unit": unit, "envName": f"TRACKER_{attr.upper()}",
            "serverDefault": defaults[attr], "webValue": values.get(key),
            "effective": values.get(key, defaults[attr]),
            "recommended": advice[attr], "maximum": max(advice[attr], defaults[attr]),
        })
    return {"memoryBytes": memory, "memorySource": source, "items": items,
            "updatedBy": row.updated_by if row else None, "updatedAt": row.updated_at if row else None}


@router.get("", dependencies=[Depends(require_admin)])
def read_limits(db: Session = Depends(get_db)) -> dict:
    return _view(db)


@router.put("")
def save_limits(body: dict = Body(), db: Session = Depends(get_db), user=Depends(require_admin),
                _csrf=Depends(require_csrf)) -> dict:
    values = body.get("values")
    if not isinstance(values, dict) or set(values) - set(LIMITS):
        raise HTTPException(422, "알 수 없는 처리 한도 항목이 있습니다")
    maximums = {item["key"]: item["maximum"] for item in _view(db)["items"]}
    stored = {}
    for key, value in values.items():
        if value is None:
            continue
        if type(value) is not int or not 1 <= value <= maximums[key]:
            raise HTTPException(422, f"{LIMITS[key][1]}은 1 이상 {maximums[key]:,} 이하로 입력하세요")
        stored[key] = value
    row = db.get(ProcessingLimits, 1, with_for_update=True)
    if row is None:
        row = ProcessingLimits(id=1)
        db.add(row)
    row.values, row.updated_by, row.updated_at = stored, user.username, datetime.now(UTC)
    audit(db, user.username, "settings.processing_limits.update", "processing_limits", "1", stored)
    db.commit()
    apply_limits(db)
    return _view(db)
