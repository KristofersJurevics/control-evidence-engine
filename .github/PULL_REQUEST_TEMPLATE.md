## What this changes

<!-- One or two sentences. Link the issue if there is one: Fixes #123 -->

## How I tested it

<!-- Commands you ran and what they printed. -->

## Checklist

- [ ] `python -m unittest -v` passes
- [ ] `python -m cee coverage --check` passes (run `python -m cee coverage` if you changed the catalog or a check)
- [ ] New or changed checks have a passing and a failing case in `tests/test_checks.py`
- [ ] If example data or output changed: `sample-output/` and `docs/demo/` are regenerated (see CONTRIBUTING.md)
- [ ] No real tenant ids, account ids, user names or secrets in fixtures or examples
- [ ] Documented limits in the README are still true, or updated
