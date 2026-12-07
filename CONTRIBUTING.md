# Contributing

Thanks for looking. This is a small, stdlib-only codebase and I want to keep it that way: no runtime
dependencies, no network calls, no credentials.

By taking part you agree to the [code of conduct](CODE_OF_CONDUCT.md), which adopts the
[Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Setup

Python 3.9 or newer. Nothing to install.

```bash
git clone https://github.com/Saivignesh-1177/control-evidence-engine.git
cd control-evidence-engine
python -m unittest -v           # 38 tests, about 2 seconds
python -m cee coverage --check  # docs/coverage.md matches the catalog
```

A virtualenv is optional; it only isolates you from whatever else is on your machine.

## Where to start

Issues labelled [`good first issue`](https://github.com/Saivignesh-1177/control-evidence-engine/labels/good%20first%20issue)
are scoped so you can finish one without knowing the whole codebase. Each names the files to touch and
the test that proves it works. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) shows how a run flows and
[docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) goes file by file.

## Adding an automated test to a control

1. Write the check in [`cee/checks.py`](cee/checks.py):

   ```python
   @check("aws_example_rule", ["aws_example_snapshot"])
   def aws_example_rule(env, params):
       """One sentence: what passing means."""
       items = need(env, "aws_example_snapshot")  # missing snapshot -> the test fails, never skips
       return [Evidence(i["Name"], i["Enabled"] is True, f"Enabled={i['Enabled']}", "aws_example_snapshot")
               for i in items]
   ```

   Return one `Evidence` per resource you looked at, passing or failing. Use `env.collected_at`, never
   the wall clock, for anything time based.
2. If the check reads a new snapshot type, add it to `SOURCES` in [`cee/snapshots.py`](cee/snapshots.py)
   with the file name and the exact read-only CLI or API command that produces it.
3. Add the test to the control in [`controls/catalog.json`](controls/catalog.json). The test id must
   start with the control id (`SI-4.aws-example-rule`). Thresholds go in `params`, not in code.
4. Add at least one passing and one failing case to `CASES` in
   [`tests/test_checks.py`](tests/test_checks.py). `test_every_check_has_cases` fails if you forget.
5. Regenerate the generated files:

   ```bash
   python -m cee coverage
   ```

## Regenerating sample output and the README visuals

If you change example data, a check, or the CLI output, regenerate everything the README shows:

```bash
rm -rf out sample-output/baseline sample-output/drifted sample-output/ledger.jsonl
python -m cee run examples/baseline --exceptions examples/exceptions.json --out sample-output/baseline --ledger sample-output/ledger.jsonl --exit-zero
python -m cee run examples/drifted  --exceptions examples/exceptions.json --out sample-output/drifted  --ledger sample-output/ledger.jsonl --exit-zero
python -m cee drift sample-output/baseline/evidence.json sample-output/drifted/evidence.json --markdown sample-output/drift.md
python tools/render_heatmap.py sample-output/baseline/evidence.json sample-output/drifted/evidence.json --out docs/demo/coverage-heatmap.svg
python tools/render_demo.py docs/demo/demo.json
```

CI regenerates the heatmap from a fresh run and fails if the committed SVG differs.
`tools/render_demo.py` runs the commands in `docs/demo/demo.json` for real and draws their output; it
stops if any command exits with a code other than the one the spec expects.

## Pull requests

- One change per PR. Say what you ran to test it.
- Fixtures and examples must be synthetic. No real tenant ids, account ids, user names or secrets.
- If your change makes a documented limit untrue, update the Limitations section in the README.

## Security issues

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
