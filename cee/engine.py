"""Evaluate a catalog against an environment and roll results up per control.

Test status:
  pass           every evidence record is ok
  fail           at least one record failed with no active exception covering it
  risk_accepted  every failing record is covered by an active exception
  manual         a human has to supply the evidence (procedure in the catalog)

Control status is the worst of its tests in this order: fail > manual > risk_accepted > pass.
A missing snapshot is a failure, never a skip: if you cannot show the evidence,
the control is not passing.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from . import __version__
from .checks import REGISTRY, Evidence, MissingSnapshot
from .exceptions import ExceptionEntry, assess, index
from .snapshots import Environment
from .util import canonical, iso, sha256_bytes

ORDER = ["pass", "risk_accepted", "manual", "fail"]


def worst(statuses: List[str]) -> str:
    return max(statuses, key=ORDER.index) if statuses else "manual"


def run_test(env: Environment, test: Dict[str, Any], exc_index) -> Dict[str, Any]:
    base = {"id": test["id"], "title": test["title"], "cis": test.get("cis", [])}
    if "manual" in test:
        return {**base, "type": "manual", "status": "manual", "procedure": test["manual"], "evidence": [],
                "exceptions_applied": [], "exceptions_ignored": []}
    try:
        records: List[Evidence] = REGISTRY[test["check"]]["fn"](env, test.get("params", {}))
    except MissingSnapshot as m:
        records = [Evidence(f"<snapshot:{m.name}>", False, "required snapshot not provided; nothing to evidence",
                            m.name)]
    applied, ignored = [], []
    for r in records:
        if r.ok:
            continue
        exc: Optional[ExceptionEntry] = exc_index.get((test["id"], r.resource))
        if exc is None:
            continue
        if exc.status == "active":
            r.exception = exc.id
            applied.append(exc.id)
        else:
            ignored.append({"id": exc.id, "status": exc.status, "reason": exc.reason})
    failing = [r for r in records if not r.ok and not r.exception]
    if failing:
        status = "fail"
    elif any(r.exception for r in records):
        status = "risk_accepted"
    else:
        status = "pass"
    ev = [r.to_dict() for r in records]
    return {**base, "type": "automated", "check": test["check"], "params": test.get("params", {}),
            "status": status, "evidence": ev, "evidence_sha256": sha256_bytes(canonical(ev)),
            "records": len(records), "failing": len(failing),
            "exceptions_applied": sorted(set(applied)), "exceptions_ignored": ignored}


def evaluate(env: Environment, catalog: Dict[str, Any], exceptions: List[Dict[str, Any]],
             as_of: Optional[datetime] = None) -> Dict[str, Any]:
    """Pure function: snapshots + catalog + register -> results. No I/O, no wall clock."""
    if as_of is not None:
        env.collected_at = as_of
    test_ids = {t["id"]: c["id"] for c in catalog["controls"] for t in c["tests"]}
    assessed = assess(exceptions, env.collected_at)
    for e in assessed:  # an exception for a test that does not exist is a typo, not a waiver
        if e.status == "active" and test_ids.get(e.raw.get("test")) != e.raw.get("control"):
            e.status, e.reason = "invalid", "control/test not in catalog"
    exc_index = index(assessed)

    controls = []
    for c in catalog["controls"]:
        tests = [run_test(env, t, exc_index) for t in c["tests"]]
        cis = sorted({ref for t in c["tests"] for ref in t.get("cis", [])})
        controls.append({
            "id": c["id"], "title": c["title"], "intent": c.get("intent", ""),
            "status": worst([t["status"] for t in tests]),
            "crosswalk": {"hipaa": c.get("hipaa", []), "cis": cis},
            "tests": tests,
        })
    summary = {s: sum(1 for c in controls if c["status"] == s) for s in ORDER}
    test_summary = {s: sum(1 for c in controls for t in c["tests"] if t["status"] == s) for s in ORDER}
    return {
        "tool": {"name": "control-evidence-engine", "version": __version__},
        "framework": catalog.get("framework"),
        "catalog_version": catalog.get("catalog_version"),
        "crosswalk_sources": catalog.get("crosswalk_sources", {}),
        "environment": env.name,
        "as_of": iso(env.collected_at),
        "summary": {"controls": summary, "tests": test_summary},
        "controls": controls,
        "exceptions": [e.to_dict() for e in assessed],
    }
