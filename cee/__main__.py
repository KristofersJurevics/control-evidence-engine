"""CLI.

  python -m cee run examples/baseline --exceptions examples/exceptions.json --out out/baseline
  python -m cee drift out/baseline/evidence.json out/drifted/evidence.json
  python -m cee verify out/baseline --snapshots examples/baseline
  python -m cee review-check out/baseline/access_review.csv
  python -m cee coverage [--check]
  python -m cee ledger-head out/ledger.jsonl [--format git-trailer]

Exit codes: run exits 1 if any control fails, drift exits 1 if any control
regressed, verify and review-check exit 1 on any problem.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .access_review import check_completed
from .catalog import DEFAULT_CATALOG, load_catalog
from .chain import read_chain, verify_chain
from .coverage import DOC, generate
from .drift import compare, to_markdown as drift_md, to_text
from .engine import evaluate
from .exceptions import load_register
from .pack import verify_pack, write_pack
from .render import LABEL
from .snapshots import load_environment
from .util import parse_time


def cmd_run(a) -> int:
    catalog_path = Path(a.catalog) if a.catalog else DEFAULT_CATALOG
    catalog = load_catalog(catalog_path)
    env = load_environment(a.environment)
    entries, exc_raw = load_register(a.exceptions)
    results = evaluate(env, catalog, entries, as_of=parse_time(a.as_of) if a.as_of else None)
    pack, head = write_pack(env, results, a.out, catalog_path.read_bytes(), exc_raw, ledger=a.ledger)

    print(f"{pack['environment']}  as of {pack['as_of']}  run {pack['run_id']}")
    print(f"snapshots: {len(pack['snapshots'])} hashed  |  catalog {pack['catalog_version']}  |  "
          f"exceptions: {len(pack['exceptions'])}")
    for c in pack["controls"]:
        failing = sum(t.get("failing", 0) for t in c["tests"])
        extra = f"  ({failing} failing record(s))" if failing else ""
        print(f"  {c['id']:<9} {LABEL[c['status']]:<14} {c['title']}{extra}")
    s = pack["summary"]["controls"]
    print(f"controls: {s['pass']} pass, {s['fail']} fail, {s['manual']} manual, {s['risk_accepted']} risk accepted")
    for e in pack["exceptions"]:
        if e["status"] != "active":
            print(f"exception {e.get('id')}: {e['status']} ({e['reason']})")
    print(f"evidence pack: {Path(a.out).as_posix()}/  run log head {head[:16]}...")
    return 1 if s["fail"] and not a.exit_zero else 0


def cmd_drift(a) -> int:
    old = json.loads(Path(a.before).read_text(encoding="utf-8"))
    new = json.loads(Path(a.after).read_text(encoding="utf-8"))
    d = compare(old, new)
    print(to_text(d))
    if a.markdown:
        Path(a.markdown).write_bytes(drift_md(d).encode("utf-8"))
    if a.json:
        Path(a.json).write_bytes((json.dumps(d, indent=2) + "\n").encode("utf-8"))
    return 1 if d["regressions"] else 0


def cmd_verify(a) -> int:
    ok, problems, notes = verify_pack(a.pack, a.snapshots, a.ledger)
    for n in notes:
        print(f"  ok   {n}")
    for p in problems:
        print(f"  FAIL {p}")
    print("VERIFIED" if ok else "TAMPERING OR CORRUPTION DETECTED")
    return 0 if ok else 1


def cmd_review_check(a) -> int:
    ok, problems = check_completed(Path(a.worksheet).read_text(encoding="utf-8-sig"))
    for p in problems:
        print(f"  {p}")
    print("worksheet complete" if ok else f"worksheet incomplete: {len(problems)} problem(s)")
    return 0 if ok else 1


def cmd_coverage(a) -> int:
    text = generate(load_catalog())
    if a.check:
        current = DOC.read_text(encoding="utf-8") if DOC.exists() else ""
        if current != text:
            print("docs/coverage.md is stale: run python -m cee coverage")
            return 1
        print("docs/coverage.md is up to date")
        return 0
    DOC.write_bytes(text.encode("utf-8"))  # LF on every OS; Path.write_text(newline=) needs 3.10
    print(f"wrote {DOC.name}")
    return 0


def cmd_ledger_head(a) -> int:
    try:
        entries = read_chain(a.ledger)
        ok, problems = verify_chain(entries)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"Invalid ledger: {exc}", file=sys.stderr)
        return 1
    if not ok:
        print("\n".join(problems), file=sys.stderr)
        return 1
    if not entries:
        print("Ledger is empty", file=sys.stderr)
        return 1
    if any(entry.get("event") != "run" for entry in entries):
        print("Expected a cross-run ledger", file=sys.stderr)
        return 1
    last = entries[-1]
    data = last.get("data")
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) for k in ("run_id", "as_of")):
        print("Last ledger entry has no run metadata", file=sys.stderr)
        return 1
    if a.format == "git-trailer":
        print(f"Evidence-Ledger-Head: {last['hash']}")
    else:
        print(f"{len(entries)} runs  run {json.dumps(data['run_id'])}  as of {json.dumps(data['as_of'])}  head {last['hash']}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="cee", description="Continuous control monitoring: snapshots in, evidence out")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="evaluate an environment and write an evidence pack")
    r.add_argument("environment", help="folder with manifest.json and snapshot files")
    r.add_argument("--out", required=True)
    r.add_argument("--exceptions", help="exceptions register (JSON)")
    r.add_argument("--catalog", help=f"controls catalog (default {DEFAULT_CATALOG.name})")
    r.add_argument("--ledger", help="append this run to a hash-chained cross-run ledger")
    r.add_argument("--as-of", help="override the evaluation time (default: manifest collected_at)")
    r.add_argument("--exit-zero", action="store_true", help="exit 0 even when controls fail")
    r.set_defaults(fn=cmd_run)

    d = sub.add_parser("drift", help="compare two evidence.json files")
    d.add_argument("before")
    d.add_argument("after")
    d.add_argument("--markdown")
    d.add_argument("--json")
    d.set_defaults(fn=cmd_drift)

    v = sub.add_parser("verify", help="check an evidence pack for tampering")
    v.add_argument("pack")
    v.add_argument("--snapshots", help="re-hash the original snapshot folder too")
    v.add_argument("--ledger")
    v.set_defaults(fn=cmd_verify)

    rc = sub.add_parser("review-check", help="validate a completed access review worksheet")
    rc.add_argument("worksheet")
    rc.set_defaults(fn=cmd_review_check)

    c = sub.add_parser("coverage", help="regenerate docs/coverage.md")
    c.add_argument("--check", action="store_true", help="exit 1 if docs/coverage.md is stale")
    c.set_defaults(fn=cmd_coverage)

    h = sub.add_parser("ledger-head", help="verify a ledger and print its head for anchoring")
    h.add_argument("ledger")
    h.add_argument("--format", choices=("summary", "git-trailer"), default="summary")
    h.set_defaults(fn=cmd_ledger_head)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
