# Control Evidence Engine (`cee`)

[![ci](https://github.com/Saivignesh-1177/control-evidence-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/control-evidence-engine/actions/workflows/ci.yml) [![license](https://img.shields.io/github/license/Saivignesh-1177/control-evidence-engine)](LICENSE)

> A control you can't evidence is an opinion.

**Problem:** at audit time most teams hand over a folder of screenshots. A screenshot shows one screen at
one moment. It does not say which resources were in scope, it cannot be re-checked, and nobody can tell
whether it was taken last week or edited since. The auditor samples, the engineer re-takes screenshots,
and the same questions come back next year.

**What this does:** `cee` is GRC as code. It reads offline JSON/CSV snapshots of an Azure, Entra ID and
AWS environment, runs automated tests mapped to 12 NIST SP 800-53 Rev 5 controls, and writes an
**evidence pack**: the result per control, every record that drove it, the SHA-256 of every input file,
and a hash-chained run log so an edited result is detectable. It also produces an access review
worksheet, applies a risk-accepted exceptions register with expiry dates, and diffs two runs to show
drift.

Stdlib-only Python 3.9+. No cloud calls, no credentials, nothing to install.

| | |
|---|---|
| **Controls** | AC-2, AC-2(3), AC-6, AC-6(5), IA-2(1), IA-5, AU-2, AU-9, CM-2, CM-6, SC-28, SI-4 |
| **Tests** | 26 automated check functions + 2 manual procedures, over 15 snapshot types |
| **Crosswalks** | CIS AWS Foundations v3.0.0, CIS Azure Foundations (by title), HIPAA Security Rule |
| **Outputs** | `evidence.json`, single-file `report.html`, `summary.md`, `access_review.csv`, `run-log.jsonl` |

## Quickstart

```bash
git clone https://github.com/Saivignesh-1177/control-evidence-engine.git && cd control-evidence-engine
python -m cee run examples/baseline --exceptions examples/exceptions.json --out out/baseline --ledger out/ledger.jsonl
python -m cee run examples/drifted  --exceptions examples/exceptions.json --out out/drifted  --ledger out/ledger.jsonl
python -m cee drift out/baseline/evidence.json out/drifted/evidence.json
python -m cee verify out/drifted --snapshots examples/drifted --ledger out/ledger.jsonl
python -m unittest -v
```

Open `out/baseline/report.html` in a browser. A committed copy of both packs is in
[`sample-output/`](sample-output).

## Demo

Two synthetic snapshots of the same environment, taken 29 days apart. The output below is pasted from
a real run of the commands above (paths shortened to `sample-output/`).

**Baseline, 2026-11-02.** One real failure (two resources non-compliant with the Azure Policy security
baseline), one finding covered by a valid exception, and two controls that need a human.

```
$ python -m cee run examples/baseline --exceptions examples/exceptions.json --out sample-output/baseline --ledger sample-output/ledger.jsonl
contoso-prod (synthetic)  as of 2026-11-02T06:00:00Z  run 20261207T062041Z-50d35f0e
snapshots: 15 hashed  |  catalog 2026.12  |  exceptions: 2
  AC-2      MANUAL         Account Management
  AC-2(3)   PASS           Account Management | Disable Accounts
  AC-6      RISK ACCEPTED  Least Privilege
  AC-6(5)   PASS           Least Privilege | Privileged Accounts
  IA-2(1)   PASS           Identification and Authentication | Multi-factor Authentication to Privileged Accounts
  IA-5      PASS           Authenticator Management
  AU-2      PASS           Event Logging
  AU-9      PASS           Protection of Audit Information
  CM-2      MANUAL         Baseline Configuration
  CM-6      FAIL           Configuration Settings  (2 failing record(s))
  SC-28     PASS           Protection of Information at Rest
  SI-4      PASS           System Monitoring
controls: 8 pass, 1 fail, 2 manual, 1 risk accepted
exception EXC-002: invalid (missing justification, approved_by)
evidence pack: sample-output/baseline/  run log head 3468720e0cb88bf6...
```

EXC-002 is in the register on purpose: it has no justification and no approver, so the engine refuses
to apply it.

**Drifted, 2026-12-01.** Some of this is config change (a guest made Owner, a Conditional Access policy
flipped to report-only, CloudTrail log validation turned off). Some of it is only time passing: nobody
touched `carol.diaz` or `carla.temp`, they just crossed 90 days idle, and exception EXC-001 expired on
2026-11-30, so the directly attached AdministratorAccess on `svc-legacy-etl` is a failure again.

```
$ python -m cee drift sample-output/baseline/evidence.json sample-output/drifted/evidence.json --markdown sample-output/drift.md
Drift: contoso-prod (synthetic) (2026-11-02T06:00:00Z) -> contoso-prod (synthetic) (2026-12-01T06:00:00Z)
8 control(s) regressed, 1 improved

  AC-2             manual -> fail          regressed
      AC-2.azure-orphaned-assignments: pass -> fail
        + Contributor @ /subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11/resourceGroups/rg-claims-prod -> 0d9c8b7a-6f5e-4d3c-9b2a-1f0e9d8c7b6a
  AC-2(3)            pass -> fail          regressed
      AC-2(3).entra-inactive-users: pass -> fail
        + carol.diaz@contoso.example
      AC-2(3).aws-unused-credentials: pass -> fail
        + carla.temp (console password)
  AC-6      risk_accepted -> fail          regressed
      AC-6.azure-owner-count: pass -> fail
        + /subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11
      AC-6.aws-no-direct-admin: risk_accepted -> fail
        + svc-legacy-etl
  AC-6(5)            pass -> fail          regressed
      AC-6(5).azure-dedicated-admin-accounts: pass -> fail
        + Owner -> auditor_fabrikam.example#EXT#@contosoexample.onmicrosoft.com
        + Owner -> bob.okafor@contoso.example
  IA-2(1)            pass -> fail          regressed
      IA-2(1).entra-admins-mfa-registered: pass -> fail
        + adm-frank.liu@contoso.example
      IA-2(1).entra-ca-mfa-admins: pass -> fail
        + CA001 Require MFA for admin roles
  IA-5               pass -> fail          regressed
      IA-5.aws-access-key-rotation: pass -> fail
        + bob.dev (access key 1)
      IA-5.aws-single-active-key: pass -> fail
        + svc-reporting
  AU-9               pass -> fail          regressed
      AU-9.aws-cloudtrail-log-validation: pass -> fail
        + org-trail
  CM-6               fail -> pass          improved
      CM-6.azure-policy-baseline: fail -> pass
        - /subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11/resourceGroups/rg-claims-prod/providers/Microsoft.Compute/virtualMachines/vm-claims-batch01 (resolved)
        - /subscriptions/9f2c4e1a-5b7d-4c3e-8a10-2d6f0e4b7c11/resourceGroups/rg-sandbox/providers/Microsoft.KeyVault/vaults/kv-sandbox-dev (resolved)
  SI-4               pass -> fail          regressed
      SI-4.azure-defender-plans: pass -> fail
        + StorageAccounts
```

**Integrity.** The clean pack verifies, including a re-hash of the original snapshots and the
cross-run ledger:

```
$ python -m cee verify sample-output/drifted --snapshots examples/drifted --ledger sample-output/ledger.jsonl
  ok   run log: 63 entries, chain intact
  ok   evidence.json: hash matches run log
  ok   report.html: hash matches run log
  ok   summary.md: hash matches run log
  ok   access_review.csv: hash matches run log
  ok   snapshots: 15 re-hashed against examples/drifted
  ok   ledger: run found, 2 run(s), chain intact
VERIFIED
```

Then I copied the baseline pack and changed CM-6 from `fail` to `pass` in `evidence.json`:

```
$ python -m cee verify <copy>/baseline
  ok   run log: 63 entries, chain intact
  ok   report.html: hash matches run log
  ok   summary.md: hash matches run log
  ok   access_review.csv: hash matches run log
  FAIL evidence.json: SHA-256 does not match run log (modified after the run)
TAMPERING OR CORRUPTION DETECTED
```

**Access review.** The drifted run's worksheet, flagged rows first (a few columns trimmed here; the CSV
also has `privilege_source`, `last_activity`, `reviewer` and `review_date`):

```
account,platform,privileged,days_inactive,flags,suggested_action,owner,decision,justification
adm-bob.okafor@contoso.example,entra,yes,46,PRIVILEGED_IDLE>30d,remove privileged role or justify,priya.raman@contoso.example,,
adm-frank.liu@contoso.example,entra,yes,2,PRIVILEGED_NO_MFA,block sign-in until MFA is registered,priya.raman@contoso.example,,
auditor_fabrikam.example#EXT#@contosoexample.onmicrosoft.com,entra,yes,6,GUEST_PRIVILEGED,remove privileged role or justify,priya.raman@contoso.example,,
carla.temp,aws,no,92,STALE>90d,disable or remove,,,
carol.diaz@contoso.example,entra,no,102,STALE>90d,disable or remove,marcus.lee@contoso.example,,
```

`python -m cee review-check <worksheet>` rejects the sheet until every row has an owner and a decision
(`keep`, `revoke` or `modify`), every flagged account kept has a justification, and a reviewer and date
are filled in. The completed sheet is the evidence for the AC-2 manual test.

## Controls and mappings

The full list, with every test, check function and source command, is generated into
[`docs/coverage.md`](docs/coverage.md). CI fails if that file is out of date.

| Control | What the automated tests check | HIPAA Security Rule | CIS (examples) |
|---|---|---|---|
| AC-2 Account Management | No Azure role assignments left pointing at deleted principals. Manual: signed-off access review | 164.308(a)(4)(ii)(C) | Azure: guest users reviewed regularly |
| AC-2(3) Disable Accounts | Entra users and AWS passwords/keys used within 90 days | 164.308(a)(3)(ii)(C) | AWS 1.12 (CIS uses 45 days) |
| AC-6 Least Privilege | At most 3 direct subscription Owners; no AdministratorAccess attached to an IAM user | 164.308(a)(4)(ii)(B), 164.312(a)(1) | AWS 1.15 |
| AC-6(5) Privileged Accounts | Subscription-level privileged roles only on groups, service principals or `adm-` accounts; no guests; AWS root has no keys | 164.308(a)(4)(ii)(B) | AWS 1.4 |
| IA-2(1) MFA, privileged | Entra admins have MFA registered; Conditional Access enforces MFA for admin roles; AWS root MFA | 164.312(d) | AWS 1.5; Azure: MFA for privileged users |
| IA-5 Authenticators | Password policy length 14 and reuse 24; keys rotated within 90 days; one active key per user | 164.308(a)(5)(ii)(D) | AWS 1.8, 1.9, 1.13, 1.14 |
| AU-2 Event Logging | Multi-region CloudTrail logging; Activity Log exported with 4 categories | 164.312(b) | AWS 3.1; Azure: diagnostic setting for Activity Log |
| AU-9 Protect Audit Info | CloudTrail log validation; KMS encryption; trail bucket blocks public access | 164.312(b) | AWS 3.2, 3.5 |
| CM-2 Baseline Configuration | AWS Config records all resource types. Manual: approved baseline document | none | AWS 3.3 |
| CM-6 Configuration Settings | Zero non-compliant resources for the security-baseline policy assignment; storage HTTPS + TLS 1.2; S3 Block Public Access | none | AWS 2.1.4; Azure: secure transfer, minimum TLS |
| SC-28 Data at Rest | Default encryption everywhere; data tagged `phi` uses SSE-KMS or a customer-managed key | 164.312(a)(2)(iv) | Azure: CMK for critical data |
| SI-4 System Monitoring | GuardDuty enabled; Defender for Cloud plans on Standard for servers, storage, Key Vault, ARM | 164.308(a)(1)(ii)(D) | Azure: Defender plans on |

I left HIPAA empty for CM-2 and CM-6. The Security Rule has no standard that maps cleanly to baseline
configuration, and a stretched mapping is worse than none in front of an auditor.

## Design choices

| Decision | Why | Tradeoff |
|---|---|---|
| Offline snapshots, never live API calls | Evidence has to be reproducible. The same snapshot gives the same result next year, and the engine needs no credentials, so it is safe to run anywhere | Someone has to collect the snapshots. I document the exact command for each one in `docs/coverage.md` |
| Time is the snapshot's `collected_at`, not the wall clock | "90 days idle" must mean 90 days at the moment the data was taken, or re-running old evidence changes the answer | A stale snapshot can look healthy. The as-of date is in the header of every report and in `evidence.json` |
| Catalog is JSON data, checks are small Python functions | Auditors and GRC staff can read and review the catalog without reading code; engineers can test each check alone | Two places to change when adding a test. The catalog validator and a unit test catch a mismatch |
| One evidence record per resource examined, pass or fail | An auditor needs to see the population, not only the exceptions. "4 buckets checked, all blocked" is evidence; "no findings" is not | Larger evidence files |
| Missing snapshot = fail | If you cannot produce the data, you cannot claim the control. Skipping would turn a collection gap into a silent pass | A broken collector turns the dashboard red. That is the point |
| Exceptions are per test and per resource, with owner, approver and expiry; max 365 days; no wildcards | A wildcard or open-ended exception is how a waiver becomes permanent. Expiry makes the finding come back by itself | More entries to maintain |
| SHA-256 of every input, hash-chained run log, optional cross-run ledger | Changing any result, artifact or log entry after the run is detectable with `verify` | Detects, does not prevent. See limitations |
| Stdlib only | Nothing to install or patch, and the tool that produces audit evidence has no third-party supply chain | I wrote my own small HTML renderer instead of using a template engine |

## Evidence pack

```
out/baseline/
  evidence.json       results, every evidence record, snapshot SHA-256s, catalog and register hashes
  report.html         single file, no scripts, fonts or external links; prints cleanly to PDF
  summary.md          for a ticket or a PR comment
  access_review.csv   reviewer worksheet
  run-log.jsonl       hash-chained: run.start, catalog, exceptions, 15 snapshots, every test and
                      control result, the hash of each artifact, run.end
```

Each test result carries `evidence_sha256`, the hash of its own evidence records, and the same hash is
written into the run log. `evidence.json` records the chain head after the last result, and the log
records the hash of `evidence.json`. Edit either side and `verify` fails.

## Exceptions register

[`examples/exceptions.json`](examples/exceptions.json). Each entry names one test and one resource:

```json
{"id": "EXC-001", "control": "AC-6", "test": "AC-6.aws-no-direct-admin", "resource": "svc-legacy-etl",
 "owner": "j.ramos@contoso.example (Data Platform lead)", "justification": "...",
 "approved_by": "ciso@contoso.example", "approved": "2026-08-01", "expires": "2026-11-30"}
```

An active exception turns that record's failure into `risk_accepted`. Expired, incomplete, wildcard,
longer than 365 days, or pointing at a test that does not exist: rejected, and the reason is printed in
the run output and the report.

## Limitations

- **The data is synthetic.** The snapshots are modelled on real API response shapes (Graph, `az`, the
  AWS credential report CSV), but I built them by hand. Some files merge several calls, for example
  CloudTrail trails plus `get-trail-status`; `docs/coverage.md` says which. There is no collector in
  this repo yet.
- **Mappings are informational, not an attestation.** A green AC-6 here means these specific tests
  passed on this snapshot. It does not mean the control is implemented in the sense an assessor would
  sign. CIS recommendation numbers are for CIS AWS Foundations v3.0.0 and shift between versions; Azure
  ones are cited by title because numbering changed between v2 and v3.
- **The hash chain detects tampering, it does not prevent it.** Someone with the tool and the snapshots
  can produce a new, internally consistent pack. The fix is to anchor the ledger head somewhere you do
  not control alone (a commit, a ticket, a WORM bucket). No signing yet.
- **One subscription, one AWS account, one region** in the examples. GuardDuty and Config are regional;
  a real collector would loop over regions.
- **Thresholds are my choices.** 90 days idle, 30 days for privileged idle in the worksheet, at most 3
  Owners, `adm-` prefix for admin accounts. All are catalog parameters.
- AC-2 and CM-2 always need a human. The engine says what to attach; it cannot judge whether a change
  ticket is real.

## Layout

| Path | What it is |
|---|---|
| [`cee/checks.py`](cee/checks.py) | The 26 check functions |
| [`controls/catalog.json`](controls/catalog.json) | Controls, tests, parameters, CIS and HIPAA crosswalks |
| [`cee/engine.py`](cee/engine.py) | Runs the catalog, applies exceptions, rolls up results |
| [`cee/pack.py`](cee/pack.py), [`cee/chain.py`](cee/chain.py) | Evidence pack writer, run log, ledger, `verify` |
| [`cee/access_review.py`](cee/access_review.py) | Worksheet and `review-check` |
| [`cee/drift.py`](cee/drift.py), [`cee/render.py`](cee/render.py) | Drift report; HTML and Markdown |
| [`examples/`](examples) | `baseline`, `drifted`, `exceptions.json` |
| [`sample-output/`](sample-output) | Committed evidence packs from the demo run |
| [`tests/`](tests) | 38 unit tests; every check has passing and failing fixtures |
| [`docs/coverage.md`](docs/coverage.md) | Generated coverage and source commands |
| [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) | How the code is organised, likely interview questions, exercises |

## Next steps

- [ ] Collectors (`az`/`aws` CLI wrappers) that write snapshots and a manifest
- [ ] Sign the ledger head (Sigstore or an Azure Key Vault key)
- [ ] OSCAL assessment-results output
- [ ] Multi-region and multi-subscription snapshots
