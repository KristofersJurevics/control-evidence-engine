"""Hash-chained logs.

Every entry carries the hash of the entry before it, and its own hash covers
its content plus that link. Editing, deleting or reordering any entry breaks
every hash after it. This detects tampering; it does not prevent someone from
regenerating a whole new, internally consistent log. Anchoring the head hash
somewhere you do not control alone (the cross-run ledger, a git commit, a
ticket) closes that gap.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .util import canonical, iso, sha256_bytes, utc_now

GENESIS = "0" * 64


def entry_hash(entry: Dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return sha256_bytes(canonical(body))


class ChainWriter:
    """Builds a chain in memory; write() puts it on disk as JSON Lines."""

    def __init__(self, clock=utc_now):
        self.entries: List[Dict[str, Any]] = []
        self.clock = clock

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def append(self, event: str, data: Dict[str, Any]) -> Dict[str, Any]:
        entry = {"seq": len(self.entries), "ts": iso(self.clock()), "event": event, "data": data, "prev": self.head}
        entry["hash"] = entry_hash(entry)
        self.entries.append(entry)
        return entry

    def write(self, path) -> None:
        data = "".join(json.dumps(e, sort_keys=True) + "\n" for e in self.entries)
        Path(path).write_bytes(data.encode("utf-8"))  # binary so the file is LF on every OS


def read_chain(path) -> List[Dict[str, Any]]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def verify_chain(entries: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    problems = []
    prev = GENESIS
    for i, e in enumerate(entries):
        if e.get("seq") != i:
            problems.append(f"entry {i}: seq is {e.get('seq')} (entries removed or reordered)")
        if e.get("prev") != prev:
            problems.append(f"entry {i}: prev link broken")
        if entry_hash(e) != e.get("hash"):
            problems.append(f"entry {i}: content does not match its hash")
        prev = e.get("hash")
    return not problems, problems


def ledger_append(path, record: Dict[str, Any], clock=utc_now) -> Dict[str, Any]:
    """Append one run to a cross-run ledger, chained to the previous run."""
    p = Path(path)
    entries = read_chain(p) if p.exists() else []
    entry = {"seq": len(entries), "ts": iso(clock()), "event": "run", "data": record,
             "prev": entries[-1]["hash"] if entries else GENESIS}
    entry["hash"] = entry_hash(entry)
    with p.open("ab") as fh:
        fh.write((json.dumps(entry, sort_keys=True) + "\n").encode("utf-8"))
    return entry
