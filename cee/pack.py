"""Write and verify an evidence pack.

A pack is a folder:
  evidence.json       machine-readable results, every evidence record, input hashes
  report.html         single-file audit report
  summary.md          short Markdown summary
  access_review.csv   reviewer worksheet
  run-log.jsonl       hash-chained log of the run

The run log and the pack point at each other: evidence.json records the chain
head after the last test result, and the log's artifact.written entries record
the SHA-256 of every file in the pack. Change either side and verify fails.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .access_review import build_rows, to_csv
from .chain import ChainWriter, ledger_append, read_chain, verify_chain
from .render import to_html, to_markdown
from .snapshots import Environment
from .util import canonical, iso, sha256_bytes, sha256_file, utc_now

ARTIFACTS = ["evidence.json", "report.html", "summary.md", "access_review.csv"]


def write_pack(env: Environment, results: Dict[str, Any], out_dir, catalog_raw: bytes, exceptions_raw: bytes,
               ledger: Optional[str] = None, clock=utc_now) -> Tuple[Dict[str, Any], str]:
    """Write the pack and return (pack, final run-log head)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    generated = clock()
    snapshots = [{"name": f.name, "file": f.file, "sha256": f.sha256, "size": f.size}
                 for f in env.files.values()]
    inputs_sha = sha256_bytes(canonical({"snapshots": snapshots, "catalog": sha256_bytes(catalog_raw),
                                         "exceptions": sha256_bytes(exceptions_raw)}))
    run_id = f"{generated.strftime('%Y%m%dT%H%M%SZ')}-{inputs_sha[:8]}"

    log = ChainWriter(clock)
    log.append("run.start", {"run_id": run_id, "tool_version": __version__, "environment": env.name,
                             "as_of": results["as_of"], "inputs_sha256": inputs_sha})
    log.append("catalog.loaded", {"sha256": sha256_bytes(catalog_raw), "version": results["catalog_version"]})
    log.append("exceptions.loaded", {"sha256": sha256_bytes(exceptions_raw),
                                     "entries": [{"id": e.get("id"), "status": e["status"]}
                                                 for e in results["exceptions"]]})
    for s in snapshots:
        log.append("snapshot.loaded", s)
    for c in results["controls"]:
        for t in c["tests"]:
            log.append("test.result", {"control": c["id"], "test": t["id"], "status": t["status"],
                                       "evidence_sha256": t.get("evidence_sha256", "")})
        log.append("control.result", {"control": c["id"], "status": c["status"]})

    pack = {**results, "run_id": run_id, "generated_at": iso(generated), "inputs_sha256": inputs_sha,
            "snapshots": snapshots, "catalog_sha256": sha256_bytes(catalog_raw),
            "exceptions_sha256": sha256_bytes(exceptions_raw), "run_log_head": log.head}

    files = {
        "evidence.json": json.dumps(pack, indent=2, sort_keys=False) + "\n",
        "report.html": to_html(pack),
        "summary.md": to_markdown(pack),
        "access_review.csv": to_csv(build_rows(env)),
    }
    for name in ARTIFACTS:
        data = files[name].encode("utf-8")
        (out / name).write_bytes(data)
        log.append("artifact.written", {"file": name, "sha256": sha256_bytes(data), "size": len(data)})
    log.append("run.end", {"run_id": run_id, "controls": results["summary"]["controls"]})
    log.write(out / "run-log.jsonl")

    if ledger:
        ledger_append(ledger, {"run_id": run_id, "environment": env.name, "as_of": results["as_of"],
                               "run_log_head": log.head,
                               "evidence_sha256": sha256_file(out / "evidence.json")}, clock)
    return pack, log.head


def verify_pack(pack_dir, snapshots_dir=None, ledger=None) -> Tuple[bool, List[str], List[str]]:
    """Return (ok, problems, notes)."""
    d = Path(pack_dir)
    problems, notes = [], []
    entries = read_chain(d / "run-log.jsonl")
    ok, chain_problems = verify_chain(entries)
    problems += [f"run-log: {p}" for p in chain_problems]
    notes.append(f"run log: {len(entries)} entries, chain {'intact' if ok else 'BROKEN'}")

    written = {e["data"]["file"]: e["data"]["sha256"] for e in entries if e["event"] == "artifact.written"}
    for name in ARTIFACTS:
        if name not in written:
            problems.append(f"{name}: not recorded in run log")
        elif not (d / name).is_file():
            problems.append(f"{name}: missing")
        elif sha256_file(d / name) != written[name]:
            problems.append(f"{name}: SHA-256 does not match run log (modified after the run)")
        else:
            notes.append(f"{name}: hash matches run log")

    try:
        pack = json.loads((d / "evidence.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, problems + [f"evidence.json unreadable: {exc}"], notes
    heads = {e["hash"] for e in entries}
    if pack.get("run_log_head") not in heads:
        problems.append("evidence.json run_log_head is not an entry in this run log")
    logged = {(e["data"]["test"], e["data"]["evidence_sha256"]) for e in entries if e["event"] == "test.result"}
    for c in pack.get("controls", []):
        for t in c["tests"]:
            if t.get("evidence_sha256") and sha256_bytes(canonical(t["evidence"])) != t["evidence_sha256"]:
                problems.append(f"{t['id']}: evidence records do not match their hash")
            if (t["id"], t.get("evidence_sha256", "")) not in logged:
                problems.append(f"{t['id']}: result not in run log")

    if snapshots_dir:
        for s in pack.get("snapshots", []):
            p = Path(snapshots_dir) / s["file"]
            if not p.is_file():
                problems.append(f"snapshot {s['file']}: not found in {snapshots_dir}")
            elif sha256_file(p) != s["sha256"]:
                problems.append(f"snapshot {s['file']}: changed since the run")
        notes.append(f"snapshots: {len(pack.get('snapshots', []))} re-hashed against {snapshots_dir}")

    if ledger:
        lentries = read_chain(ledger)
        lok, lprob = verify_chain(lentries)
        problems += [f"ledger: {p}" for p in lprob]
        final_head = entries[-1]["hash"] if entries else ""
        if not any(e["data"].get("run_log_head") == final_head for e in lentries):
            problems.append("ledger: this run's final head is not recorded")
        else:
            notes.append(f"ledger: run found, {len(lentries)} run(s), chain {'intact' if lok else 'BROKEN'}")
    return not problems, problems, notes
