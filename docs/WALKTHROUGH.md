# Walkthrough

This is my guide to the code: how a run flows, what each file does, the questions I expect from an
interviewer or an auditor, and three small exercises to extend it. If you can do the exercises without
looking at the hints, you can defend every line.

## How one run flows

```
examples/baseline/*.json|csv  ──load_environment()──>  Environment (data + SHA-256 per file)
controls/catalog.json         ──load_catalog()─────>   validated catalog
examples/exceptions.json      ──load_register()────>   raw entries
                                       │
                                       ▼
                         engine.evaluate()   pure function, no I/O, no wall clock
                           for each control, for each test:
                             check fn(env, params) -> [Evidence, ...]
                             apply active exceptions per (test id, resource)
                             status = pass | fail | risk_accepted | manual
                           control status = worst test
                                       │
                                       ▼
                         pack.write_pack()
                           run-log.jsonl  (hash chain)  <──┐
                           evidence.json, report.html,     │ hashes of each artifact
                           summary.md, access_review.csv ──┘
                           optional ledger.jsonl (one entry per run, chained)
```

`verify` walks the same path backwards: recompute the chain, re-hash every artifact, re-hash each
test's evidence records, and optionally re-hash the original snapshot files and check the ledger.

## File by file

| File | What it does | Read this first |
|---|---|---|
| `cee/util.py` | Timestamp parsing (handles `Z` and Graph's 7-digit fractions on Python 3.9), SHA-256 helpers, canonical JSON | `canonical()`: sorted keys and fixed separators, so the same data always hashes the same |
| `cee/snapshots.py` | `SOURCES` lists every snapshot type with its file name and the real CLI/API command. `load_environment()` reads `manifest.json` and whatever snapshot files exist, and hashes the raw bytes | A missing file is not an error here. The checks that need it fail later, on purpose |
| `cee/checks.py` | 26 check functions registered with `@check(name, snapshots)`. Each returns one `Evidence` record per resource it looked at | `need()` raises `MissingSnapshot`; `_none_in_scope()` is the explicit "nothing to check" record |
| `controls/catalog.json` | The controls, each with tests. A test is either `check` + `params` or `manual` + a procedure. CIS refs live on tests, HIPAA refs on controls | Thresholds (90 days, 3 owners, `adm-`) are params here, not constants in code |
| `cee/catalog.py` | Validates the catalog: test ids prefixed by control id, unique ids, exactly one of check/manual, every check exists | Run on every load, so a typo cannot drop a test silently |
| `cee/exceptions.py` | Assesses each register entry as `active`, `expired` or `invalid` against the snapshot date | `REQUIRED`, the wildcard rule and the 365-day limit |
| `cee/engine.py` | `run_test()` calls the check, converts `MissingSnapshot` into a failing record, applies exceptions. `evaluate()` rolls up per control | `ORDER = ["pass", "risk_accepted", "manual", "fail"]` decides the roll-up |
| `cee/chain.py` | `ChainWriter` appends entries whose hash covers content + previous hash. `verify_chain()` checks seq, links and hashes. `ledger_append()` chains whole runs | `entry_hash()` hashes everything except the `hash` field |
| `cee/pack.py` | Writes the five files and the run log; `verify_pack()` checks them | The two-way binding: pack records the log head, log records the pack's hashes |
| `cee/render.py` | Markdown summary and the single-file HTML report. Everything from a snapshot goes through `html.escape` | No `<script>`, no external URLs. A test enforces it |
| `cee/access_review.py` | Joins Entra users, Azure RBAC, Entra admin flags, the AWS credential report and AdministratorAccess holders into one worksheet. `check_completed()` validates a filled-in sheet | Root is privileged but never flagged for idleness: an unused root user is the goal |
| `cee/drift.py` | Compares two `evidence.json` files per control and per test, listing newly failing and resolved resources | `_direction()` uses the same `ORDER` as the engine |
| `cee/coverage.py` | Generates `docs/coverage.md` from the catalog, registry and `SOURCES` | A unit test and CI both fail if the committed file differs |
| `cee/__main__.py` | CLI: `run`, `drift`, `verify`, `review-check`, `coverage` | Exit codes: run 1 on any failing control, drift 1 on any regression |
| `tests/test_checks.py` | `CASES` table: every check has at least one passing and one failing fixture | `test_every_check_has_cases` fails if you add a check without fixtures |
| `tests/test_engine.py` | Example results, exceptions, pack contents, five tamper scenarios, drift, access review, catalog, docs, HTML safety, CLI exit codes | `EvidencePack` uses a fixed clock so results are stable |

## Five questions I expect, and my answers

**1. "How do I know this evidence wasn't edited after the run?"**
Every input file is hashed when it is read. Every test result has a hash of its evidence records. All of
that goes into a hash chain where each entry includes the previous entry's hash, and the chain records
the SHA-256 of each output file. `python -m cee verify` recomputes all of it. Changing one character in
`evidence.json` fails verification (the README shows this). The honest limit: someone who controls the
tool and the inputs can generate a fresh, consistent pack. That is why there is a ledger, and why its
head should be anchored somewhere outside the operator's control, such as a commit or a WORM bucket.
Signing is on the roadmap.

**2. "Why offline snapshots instead of calling the APIs directly?"**
Reproducibility and separation of duties. An auditor can re-run the engine on the exact files I ran it on
and get the same answer, because the clock is the snapshot's `collected_at`. The engine holds no
credentials, so it can run in CI or on an auditor's laptop. Collection is a separate, read-only step,
and `docs/coverage.md` lists the command for each file. The cost is that someone has to collect, and a
stale snapshot can look healthy, which is why the as-of date sits in the report header and in
`evidence.json`.

**3. "What happens when a check can't run?"**
It fails. If the GuardDuty snapshot is missing, SI-4 fails with the record
`<snapshot:aws_guardduty>: required snapshot not provided`. Treating missing data as a skip would turn a
broken collector into a silent pass, which is the exact failure mode screenshots have. There is a test
for this (`test_missing_snapshot_fails_instead_of_skipping`).

**4. "How do you stop exceptions from becoming permanent?"**
Each exception covers one test and one named resource, needs an owner, justification, approver and an
expiry date, and cannot run longer than 365 days from approval. Wildcards are rejected. Expiry is checked
against the snapshot date, so on the first run after it expires the finding is a failure again with no
one having to remember. In the demo, EXC-001 expired on 2026-11-30 and AC-6 went from risk accepted to
fail on 2026-12-01.

**5. "Does a pass here mean we're compliant with HIPAA or CIS?"**
No. A pass means these specific automated tests passed on this snapshot. The crosswalk tells you which
HIPAA safeguard or CIS recommendation a test relates to, so the evidence can be reused, but it is not an
attestation. I left HIPAA blank for CM-2 and CM-6 because there is no clean mapping. CIS AWS numbers
are for v3.0.0 and move between versions; Azure ones are cited by title for that reason.

Follow-ups worth preparing: why 90 days (it is a parameter; CIS uses 45 for AWS credentials and I chose
90 to match a common access-review cadence), why `adm-` (a naming convention is the simplest signal of a
dedicated admin account; a real tenant could use a group or an extension attribute instead), and why the
roll-up puts manual above risk accepted (unverified is worse than known and accepted).

## Exercises

**1. Add control IA-5(1), Password-based Authentication.**
Goal: a test that the AWS password policy requires symbols, numbers, upper and lower case, and lets
users change their own password.
- Hint: the data is already in `aws_password_policy.json` (`RequireSymbols`, `RequireNumbers`, ...).
- Hint: write `aws_password_complexity` in `checks.py` with `@check(..., ["aws_password_policy"])`,
  returning one `Evidence` per setting, like `aws_password_policy_strength` does.
- Hint: add a control to `catalog.json` with id `IA-5(1)` and a test id starting `IA-5(1).`. HIPAA:
  164.308(a)(5)(ii)(D).
- Add a pass and a fail case to `CASES` in `tests/test_checks.py`, then run
  `python -m cee coverage` and `python -m unittest`. The tests tell you if you missed a step.

**2. Add Key Vault purge protection under CP-9 or SC-12.**
Goal: a new snapshot type and a check that every vault has soft delete and purge protection.
- Hint: add `"azure_key_vaults"` to `SOURCES` with the command `az keyvault list` (then
  `az keyvault show` per vault, because `list` does not return all properties).
- Hint: the fields are `properties.enableSoftDelete` and `properties.enablePurgeProtection`.
- Hint: add the file to both example folders. Decide what the drifted environment should show, and
  update `test_drifted` in `tests/test_engine.py` if the expected statuses change.

**3. Let a completed review close the AC-2 manual test.**
Goal: `python -m cee run ... --review completed.csv` turns `AC-2.access-review-signoff` from manual
into pass when `check_completed()` accepts the sheet, and records the worksheet's SHA-256 as evidence.
- Hint: add the argument in `__main__.py`, pass the text into `evaluate()`, and in `run_test()` handle
  manual tests that have a `"satisfied_by": "access_review"` key in the catalog.
- Hint: think about which review is valid. A sheet from an older run should not count; compare the
  accounts in the sheet with `build_rows()` for the current snapshot.

## Re-run every demo

```bash
# results for both environments, chained into one ledger
python -m cee run examples/baseline --exceptions examples/exceptions.json --out out/baseline --ledger out/ledger.jsonl
python -m cee run examples/drifted  --exceptions examples/exceptions.json --out out/drifted  --ledger out/ledger.jsonl

# what changed between them
python -m cee drift out/baseline/evidence.json out/drifted/evidence.json --markdown out/drift.md

# integrity, including the original snapshots and the ledger
python -m cee verify out/baseline --snapshots examples/baseline --ledger out/ledger.jsonl

# tamper demo: change one result in a copy, then verify the copy
cp -r out/baseline out/tampered
sed -i 's/"status": "fail"/"status": "pass"/' out/tampered/evidence.json
python -m cee verify out/tampered

# access review: a blank sheet is rejected until it is filled in
python -m cee review-check out/drifted/access_review.csv

# run without the exceptions register: AC-6 fails in the baseline too
python -m cee run examples/baseline --out out/no-exceptions

# docs and tests
python -m cee coverage --check
python -m unittest -v
```

`out/` is git-ignored. The committed packs in `sample-output/` came from the same commands with
`--out sample-output/...`.
