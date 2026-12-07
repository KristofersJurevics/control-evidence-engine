# Architecture

`cee` is a batch tool. It reads files, evaluates them, writes files. There is no server, no database
and no network access. This page is the map; [WALKTHROUGH.md](WALKTHROUGH.md) goes file by file.

## Data flow

```mermaid
flowchart LR
  subgraph collect["Collection (outside cee, read-only)"]
    az["az / Graph exports"]
    aws["aws CLI exports"]
  end
  az --> snap
  aws --> snap
  snap["Snapshot folder<br/>manifest.json + 15 JSON/CSV files"]
  cat["controls/catalog.json<br/>12 controls, 28 tests,<br/>params, HIPAA + CIS refs"]
  exc["exceptions.json<br/>owner, approver, expiry"]

  snap -->|"load_environment()<br/>SHA-256 per file"| eng
  cat -->|"load_catalog()<br/>validated"| eng
  exc -->|"load_register()<br/>active / expired / invalid"| eng

  eng["engine.evaluate()<br/>pure function, clock = collected_at"]
  checks["checks.py<br/>26 check functions"]
  eng <--> checks

  eng -->|"write_pack()"| pack
  subgraph pack["Evidence pack"]
    ej[evidence.json]
    rh[report.html]
    sm[summary.md]
    ar[access_review.csv]
    rl["run-log.jsonl<br/>hash chain"]
  end
  pack -->|"one entry per run"| led["ledger.jsonl<br/>cross-run chain"]

  pack --> drift["cee drift<br/>run A vs run B"]
  pack --> verify["cee verify<br/>re-hash everything"]
  ar --> rc["cee review-check<br/>human sign-off"]
```

## The four commands that matter

| Command | Reads | Writes | Exit code |
|---|---|---|---|
| `cee run` | snapshot folder, catalog, exceptions | evidence pack, optional ledger entry | 1 if any control fails (`--exit-zero` to override) |
| `cee drift` | two `evidence.json` | text, optional Markdown | 1 if any control regressed |
| `cee verify` | a pack, optional snapshots and ledger | nothing | 1 on any hash mismatch |
| `cee review-check` | a filled-in `access_review.csv` | nothing | 1 until every row has an owner and decision |

## Status roll-up

Each check returns one evidence record per resource it examined. The engine turns records into a test
status, then rolls tests up into a control status, worst first:

```mermaid
flowchart TB
  r["evidence records for one test"] --> q1{"any record failing<br/>with no active exception?"}
  q1 -- yes --> fail[fail]
  q1 -- no --> q2{"any failing record<br/>covered by an exception?"}
  q2 -- yes --> ra[risk_accepted]
  q2 -- no --> pass[pass]
  m["manual test<br/>(procedure in catalog)"] --> man[manual]
  fail & ra & pass & man --> roll["control status = worst of its tests<br/>fail > manual > risk_accepted > pass"]
```

A snapshot that a check needs but that is missing produces a failing record, not a skip.

## Integrity model

```mermaid
sequenceDiagram
  participant E as engine
  participant L as run-log.jsonl
  participant P as evidence.json
  participant A as other artifacts
  participant G as ledger.jsonl
  E->>L: run.start, catalog hash, exceptions hash
  E->>L: one entry per snapshot (SHA-256)
  E->>L: one entry per test (evidence_sha256) and per control
  E->>P: results + chain head after last result
  E->>A: report.html, summary.md, access_review.csv
  E->>L: SHA-256 of every artifact, run.end
  E->>G: run id + final head, chained to the previous run
  Note over L,P: verify recomputes the chain and every hash.<br/>Edit any one side and it fails.
```

What this protects against: someone editing a result, an artifact, a log entry or a past run after the
fact. What it does not protect against: someone who has the tool and the snapshots generating a new,
internally consistent pack. Anchoring the ledger head outside the operator's control (a commit, a
ticket, a WORM bucket) closes most of that gap; signing is not implemented yet.

## Module map

| Module | Responsibility |
|---|---|
| `cee/snapshots.py` | `SOURCES` (snapshot types and the command for each), loading, hashing raw bytes |
| `cee/catalog.py` | Catalog validation |
| `cee/checks.py` | The check registry and 26 check functions |
| `cee/exceptions.py` | Exceptions register assessment |
| `cee/engine.py` | Running tests, applying exceptions, roll-up |
| `cee/chain.py` | Hash chain writer, verifier, ledger |
| `cee/pack.py` | Writing and verifying the pack |
| `cee/render.py` | HTML report and Markdown summary |
| `cee/access_review.py` | Worksheet and `review-check` |
| `cee/drift.py` | Run-to-run comparison |
| `cee/coverage.py` | Generates `docs/coverage.md` |
| `tools/render_heatmap.py` | Draws `docs/demo/coverage-heatmap.svg` from evidence packs |
| `tools/render_demo.py` | Runs the demo commands and draws `docs/demo/demo.svg` |
