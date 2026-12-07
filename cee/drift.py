"""Compare two evidence packs and report what changed state."""
from __future__ import annotations

from typing import Any, Dict, List

from .engine import ORDER


def _failing(test: Dict[str, Any]) -> set:
    return {e["resource"] for e in test.get("evidence", []) if not e["ok"] and not e.get("exception")}


def compare(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    old_c = {c["id"]: c for c in old["controls"]}
    new_c = {c["id"]: c for c in new["controls"]}
    changes: List[Dict[str, Any]] = []
    for cid in list(old_c) + [c for c in new_c if c not in old_c]:
        a, b = old_c.get(cid), new_c.get(cid)
        before = a["status"] if a else "absent"
        after = b["status"] if b else "absent"
        old_t = {t["id"]: t for t in (a or {}).get("tests", [])}
        tests = []
        for t in (b or {}).get("tests", []):
            prev = old_t.get(t["id"])
            if prev and prev["status"] == t["status"] and _failing(prev) == _failing(t):
                continue
            tests.append({
                "id": t["id"], "before": prev["status"] if prev else "absent", "after": t["status"],
                "newly_failing": sorted(_failing(t) - (_failing(prev) if prev else set())),
                "resolved": sorted((_failing(prev) if prev else set()) - _failing(t)),
            })
        if before != after or tests:
            changes.append({"control": cid, "before": before, "after": after,
                            "direction": _direction(before, after), "tests": tests})
    return {
        "from": {"environment": old.get("environment"), "as_of": old.get("as_of"), "run_id": old.get("run_id")},
        "to": {"environment": new.get("environment"), "as_of": new.get("as_of"), "run_id": new.get("run_id")},
        "regressions": sum(1 for c in changes if c["direction"] == "regressed"),
        "improvements": sum(1 for c in changes if c["direction"] == "improved"),
        "changes": changes,
    }


def _direction(before: str, after: str) -> str:
    if before == after:
        return "changed-within"
    if before not in ORDER or after not in ORDER:
        return "added-or-removed"
    return "regressed" if ORDER.index(after) > ORDER.index(before) else "improved"


def to_text(d: Dict[str, Any]) -> str:
    lines = [f"Drift: {d['from']['environment']} ({d['from']['as_of']}) -> "
             f"{d['to']['environment']} ({d['to']['as_of']})",
             f"{d['regressions']} control(s) regressed, {d['improvements']} improved", ""]
    for c in d["changes"]:
        lines.append(f"  {c['control']:<9} {c['before']:>13} -> {c['after']:<13} {c['direction']}")
        for t in c["tests"]:
            lines.append(f"      {t['id']}: {t['before']} -> {t['after']}")
            for r in t["newly_failing"]:
                lines.append(f"        + {r}")
            for r in t["resolved"]:
                lines.append(f"        - {r} (resolved)")
    if not d["changes"]:
        lines.append("  no control changed state")
    return "\n".join(lines)


def to_markdown(d: Dict[str, Any]) -> str:
    out = [f"# Drift report", "",
           f"From **{d['from']['environment']}** ({d['from']['as_of']}) to "
           f"**{d['to']['environment']}** ({d['to']['as_of']}).", "",
           f"{d['regressions']} control(s) regressed, {d['improvements']} improved.", "",
           "| Control | Before | After | Direction | Newly failing | Resolved |", "|---|---|---|---|---|---|"]
    for c in d["changes"]:
        nf = sum(len(t["newly_failing"]) for t in c["tests"])
        rs = sum(len(t["resolved"]) for t in c["tests"])
        out.append(f"| {c['control']} | {c['before']} | {c['after']} | {c['direction']} | {nf} | {rs} |")
    return "\n".join(out) + "\n"
