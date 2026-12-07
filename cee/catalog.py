"""Controls catalog: data, not code. Validated on load so a typo cannot silently drop a test."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .checks import REGISTRY

DEFAULT_CATALOG = Path(__file__).resolve().parents[1] / "controls" / "catalog.json"


class CatalogError(ValueError):
    pass


def validate(catalog: Dict[str, Any]) -> List[str]:
    """Return a list of problems. Empty means the catalog is usable."""
    problems: List[str] = []
    seen_controls, seen_tests = set(), set()
    for c in catalog.get("controls", []):
        cid = c.get("id")
        if not cid or not c.get("title"):
            problems.append(f"control without id/title: {c!r:.60}")
            continue
        if cid in seen_controls:
            problems.append(f"duplicate control {cid}")
        seen_controls.add(cid)
        if not isinstance(c.get("hipaa", []), list):
            problems.append(f"{cid}: hipaa must be a list")
        if not c.get("tests"):
            problems.append(f"{cid}: no tests")
        for t in c.get("tests", []):
            tid = t.get("id", "")
            if not tid.startswith(cid + "."):
                problems.append(f"{cid}: test id {tid!r} must start with '{cid}.'")
            if tid in seen_tests:
                problems.append(f"duplicate test {tid}")
            seen_tests.add(tid)
            if ("check" in t) == ("manual" in t):
                problems.append(f"{tid}: needs exactly one of 'check' or 'manual'")
            elif "check" in t and t["check"] not in REGISTRY:
                problems.append(f"{tid}: unknown check {t['check']!r}")
    return problems


def load_catalog(path=None) -> Dict[str, Any]:
    p = Path(path) if path else DEFAULT_CATALOG
    catalog = json.loads(p.read_text(encoding="utf-8"))
    problems = validate(catalog)
    if problems:
        raise CatalogError("; ".join(problems))
    return catalog
