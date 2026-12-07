"""Risk-accepted exceptions register.

An exception covers one failing resource in one test. It must name an owner,
a justification, an approver and an expiry date. Anything incomplete is
rejected, and an expired exception stops applying, so the finding comes back
as a failure on the next run without anyone having to remember it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REQUIRED = ("id", "control", "test", "resource", "owner", "justification", "approved_by", "expires")
MAX_DAYS = 365


@dataclass
class ExceptionEntry:
    raw: Dict[str, Any]
    status: str  # active | expired | invalid
    reason: str = ""

    @property
    def id(self) -> str:
        return str(self.raw.get("id", "?"))

    def to_dict(self) -> Dict[str, Any]:
        return {**self.raw, "status": self.status, "reason": self.reason}


def _date(value: Any) -> Optional[date]:
    try:
        return datetime.strptime(str(value), "%Y-%m-%d").date()
    except ValueError:
        return None


def assess(entries: List[Dict[str, Any]], as_of: datetime) -> List[ExceptionEntry]:
    out = []
    today = as_of.date()
    for e in entries:
        missing = [k for k in REQUIRED if not str(e.get(k, "")).strip()]
        if missing:
            out.append(ExceptionEntry(e, "invalid", f"missing {', '.join(missing)}"))
            continue
        if e["resource"].strip() == "*":
            out.append(ExceptionEntry(e, "invalid", "wildcard resource not allowed; name the resource"))
            continue
        expires = _date(e["expires"])
        if expires is None:
            out.append(ExceptionEntry(e, "invalid", "expires must be YYYY-MM-DD"))
            continue
        approved = _date(e.get("approved", ""))
        if approved and (expires - approved).days > MAX_DAYS:
            out.append(ExceptionEntry(e, "invalid", f"longer than {MAX_DAYS} days"))
            continue
        if today > expires:
            out.append(ExceptionEntry(e, "expired", f"expired {expires.isoformat()}"))
            continue
        out.append(ExceptionEntry(e, "active", f"valid until {expires.isoformat()}"))
    return out


def load_register(path) -> Tuple[List[Dict[str, Any]], bytes]:
    if not path:
        return [], b""
    raw = Path(path).read_bytes()
    data = json.loads(raw.decode("utf-8-sig"))
    return list(data.get("exceptions", [])), raw


def index(assessed: List[ExceptionEntry]) -> Dict[Tuple[str, str], ExceptionEntry]:
    """(test id, resource) -> entry. Active entries win over expired/invalid ones for the same key."""
    rank = {"active": 2, "expired": 1, "invalid": 0}
    idx: Dict[Tuple[str, str], ExceptionEntry] = {}
    for e in assessed:
        key = (str(e.raw.get("test", "")), str(e.raw.get("resource", "")))
        if key not in idx or rank[e.status] > rank[idx[key].status]:
            idx[key] = e
    return idx
