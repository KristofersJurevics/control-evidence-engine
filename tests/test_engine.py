"""End-to-end tests on the example environments: results, exceptions, evidence pack, tamper detection, drift."""
import csv
import io
import json
import shutil
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timezone
from pathlib import Path

from cee.__main__ import main
from cee.access_review import COLUMNS, build_rows, check_completed, to_csv
from cee.catalog import load_catalog, validate
from cee.chain import ChainWriter, read_chain, verify_chain
from cee.coverage import DOC, generate
from cee.drift import compare
from cee.engine import evaluate
from cee.exceptions import assess
from cee.pack import verify_pack, write_pack
from cee.render import to_html
from cee.snapshots import SOURCES, load_environment

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
CATALOG = ROOT / "controls" / "catalog.json"
FIXED = datetime(2026, 12, 7, 9, 0, tzinfo=timezone.utc)


def statuses(results):
    return {c["id"]: c["status"] for c in results["controls"]}


def evaluate_example(name, register=True):
    env = load_environment(EX / name)
    entries = json.loads((EX / "exceptions.json").read_text())["exceptions"] if register else []
    return env, evaluate(env, load_catalog(), entries)


class ExampleResults(unittest.TestCase):
    def test_baseline(self):
        _, r = evaluate_example("baseline")
        self.assertEqual(statuses(r), {
            "AC-2": "manual", "AC-2(3)": "pass", "AC-6": "risk_accepted", "AC-6(5)": "pass", "IA-2(1)": "pass",
            "IA-5": "pass", "AU-2": "pass", "AU-9": "pass", "CM-2": "manual", "CM-6": "fail", "SC-28": "pass",
            "SI-4": "pass"})

    def test_drifted(self):
        _, r = evaluate_example("drifted")
        s = statuses(r)
        self.assertEqual({k for k, v in s.items() if v == "pass"}, {"AU-2", "CM-6", "SC-28"})
        self.assertEqual(s["CM-2"], "manual")
        self.assertEqual(sum(v == "fail" for v in s.values()), 8)

    def test_every_snapshot_loaded_and_hashed(self):
        env = load_environment(EX / "baseline")
        self.assertEqual(set(env.files), set(SOURCES))
        for f in env.files.values():
            self.assertRegex(f.sha256, r"^[0-9a-f]{64}$")

    def test_missing_snapshot_fails_instead_of_skipping(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(EX / "baseline", tmp / "env")
        (tmp / "env" / "aws_guardduty.json").unlink()
        r = evaluate(load_environment(tmp / "env"), load_catalog(), [])
        si4 = next(c for c in r["controls"] if c["id"] == "SI-4")
        self.assertEqual(si4["status"], "fail")
        self.assertIn("<snapshot:aws_guardduty>", json.dumps(si4))


class Exceptions(unittest.TestCase):
    def entry(self, **kw):
        e = {"id": "EXC-9", "control": "AC-6", "test": "AC-6.aws-no-direct-admin", "resource": "svc-legacy-etl",
             "owner": "o", "justification": "j", "approved_by": "a", "approved": "2026-08-01", "expires": "2026-11-30"}
        e.update(kw)
        return e

    def test_active_exception_turns_fail_into_risk_accepted(self):
        env = load_environment(EX / "baseline")
        r = evaluate(env, load_catalog(), [self.entry()])
        self.assertEqual(statuses(r)["AC-6"], "risk_accepted")

    def test_without_exception_it_fails(self):
        _, r = evaluate_example("baseline", register=False)
        self.assertEqual(statuses(r)["AC-6"], "fail")

    def test_expired_exception_is_a_failure_again(self):
        _, r = evaluate_example("drifted")
        ac6 = next(c for c in r["controls"] if c["id"] == "AC-6")
        test = next(t for t in ac6["tests"] if t["id"] == "AC-6.aws-no-direct-admin")
        self.assertEqual(test["status"], "fail")
        self.assertEqual(test["exceptions_ignored"][0]["status"], "expired")

    def test_expiry_day_itself_is_still_valid(self):
        self.assertEqual(assess([self.entry()], datetime(2026, 11, 30, 23, 0, tzinfo=timezone.utc))[0].status, "active")
        self.assertEqual(assess([self.entry()], datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))[0].status, "expired")

    def test_incomplete_or_unbounded_exceptions_rejected(self):
        now = datetime(2026, 11, 2, tzinfo=timezone.utc)
        cases = {"no justification": self.entry(justification=" "), "no owner": self.entry(owner=""),
                 "wildcard": self.entry(resource="*"), "bad date": self.entry(expires="30/11/2026"),
                 "too long": self.entry(approved="2026-01-01", expires="2027-06-01")}
        for label, e in cases.items():
            with self.subTest(label):
                self.assertEqual(assess([e], now)[0].status, "invalid")

    def test_exception_for_unknown_test_rejected(self):
        env = load_environment(EX / "baseline")
        r = evaluate(env, load_catalog(), [self.entry(test="AC-6.typo")])
        self.assertEqual(r["exceptions"][0]["status"], "invalid")
        self.assertEqual(statuses(r)["AC-6"], "fail")


class EvidencePack(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.out = self.tmp / "pack"
        self.ledger = self.tmp / "ledger.jsonl"
        env, r = evaluate_example("baseline")
        reg = (EX / "exceptions.json").read_bytes()
        self.pack, self.head = write_pack(env, r, self.out, CATALOG.read_bytes(), reg, ledger=str(self.ledger),
                                          clock=lambda: FIXED)

    def test_ledger_head_reports_verified_last_run(self):
        env, results = evaluate_example("drifted")
        pack, _ = write_pack(env, results, self.tmp / "pack2", CATALOG.read_bytes(), b"",
                             ledger=str(self.ledger), clock=lambda: FIXED)
        last = read_chain(self.ledger)[-1]
        with unittest.mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(main(["ledger-head", str(self.ledger)]), 0)
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        for value in ("2 runs", pack["run_id"], pack["as_of"], last["hash"]):
            self.assertIn(value, out.getvalue())
        with unittest.mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(main(["ledger-head", str(self.ledger), "--format", "git-trailer"]), 0)
        self.assertEqual(out.getvalue(), f"Evidence-Ledger-Head: {last['hash']}\n")

    def test_ledger_head_rejects_tampering_without_printing_a_hash(self):
        env, results = evaluate_example("drifted")
        write_pack(env, results, self.tmp / "pack2", CATALOG.read_bytes(), b"",
                   ledger=str(self.ledger), clock=lambda: FIXED)
        entries = read_chain(self.ledger)
        entries[0]["data"]["as_of"] = "2000-01-01"
        self.ledger.write_text("".join(json.dumps(e) + "\n" for e in entries))
        with unittest.mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
                unittest.mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(main(["ledger-head", str(self.ledger)]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("hash", err.getvalue())

    def test_ledger_head_rejects_empty_and_malformed_input(self):
        for content in ("", "not json\n", "[]\n"):
            self.ledger.write_text(content)
            with self.subTest(content=content), \
                    unittest.mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
                    unittest.mock.patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(main(["ledger-head", str(self.ledger)]), 1)
            self.assertEqual(out.getvalue(), "")

    def test_ledger_head_rejects_a_different_kind_of_chain(self):
        chain = ChainWriter(clock=lambda: FIXED)
        chain.append("run.start", {"run_id": "example", "as_of": "2026-12-07"})
        chain.write(self.ledger)
        with unittest.mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
                unittest.mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(main(["ledger-head", str(self.ledger)]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("cross-run ledger", err.getvalue())

    def test_pack_contents(self):
        for f in ("evidence.json", "report.html", "summary.md", "access_review.csv", "run-log.jsonl"):
            self.assertTrue((self.out / f).is_file(), f)
        ev = json.loads((self.out / "evidence.json").read_text())
        self.assertEqual(len(ev["snapshots"]), len(SOURCES))
        self.assertEqual(ev["generated_at"], "2026-12-07T09:00:00Z")
        self.assertEqual(ev["as_of"], "2026-11-02T06:00:00Z")

    def test_clean_pack_verifies(self):
        ok, problems, _ = verify_pack(self.out, EX / "baseline", self.ledger)
        self.assertTrue(ok, problems)

    def test_edited_evidence_detected(self):
        p = self.out / "evidence.json"
        p.write_text(p.read_text().replace('"status": "fail"', '"status": "pass"'))
        ok, problems, _ = verify_pack(self.out)
        self.assertFalse(ok)
        self.assertTrue(any("evidence.json" in x for x in problems))

    def test_edited_report_detected(self):
        p = self.out / "report.html"
        p.write_text(p.read_text().replace("FAIL", "PASS"))
        self.assertFalse(verify_pack(self.out)[0])

    def test_edited_run_log_detected(self):
        p = self.out / "run-log.jsonl"
        lines = p.read_text().splitlines()
        e = json.loads(lines[-2])
        e["data"]["sha256"] = "0" * 64
        lines[-2] = json.dumps(e, sort_keys=True)
        p.write_text("\n".join(lines) + "\n")
        ok, problems, _ = verify_pack(self.out)
        self.assertFalse(ok)
        self.assertTrue(any("does not match its hash" in x for x in problems))

    def test_deleted_run_log_entry_detected(self):
        p = self.out / "run-log.jsonl"
        lines = p.read_text().splitlines()
        del lines[5]
        p.write_text("\n".join(lines) + "\n")
        self.assertFalse(verify_pack(self.out)[0])

    def test_changed_snapshot_detected(self):
        snaps = self.tmp / "snaps"
        shutil.copytree(EX / "baseline", snaps)
        p = snaps / "aws_password_policy.json"
        p.write_text(p.read_text().replace('"MinimumPasswordLength": 14', '"MinimumPasswordLength": 8'))
        ok, problems, _ = verify_pack(self.out, snaps)
        self.assertFalse(ok)
        self.assertTrue(any("aws_password_policy.json" in x for x in problems))

    def test_ledger_chains_runs(self):
        env, r = evaluate_example("drifted")
        write_pack(env, r, self.tmp / "pack2", CATALOG.read_bytes(), b"", ledger=str(self.ledger), clock=lambda: FIXED)
        entries = read_chain(self.ledger)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[1]["prev"], entries[0]["hash"])
        self.assertTrue(verify_chain(entries)[0])
        self.assertEqual(entries[0]["data"]["run_log_head"], self.head)


class Chain(unittest.TestCase):
    def test_reorder_detected(self):
        w = ChainWriter(clock=lambda: FIXED)
        for i in range(3):
            w.append("e", {"i": i})
        e = list(w.entries)
        e[1], e[2] = e[2], e[1]
        self.assertFalse(verify_chain(e)[0])


class Drift(unittest.TestCase):
    def test_baseline_to_drifted(self):
        _, a = evaluate_example("baseline")
        _, b = evaluate_example("drifted")
        d = compare(a, b)
        by = {c["control"]: c for c in d["changes"]}
        self.assertEqual(by["CM-6"]["direction"], "improved")
        self.assertEqual(by["AC-6"]["before"], "risk_accepted")
        self.assertEqual(by["AC-6"]["after"], "fail")
        self.assertEqual(d["regressions"], 8)
        self.assertNotIn("AU-2", by)
        newly = {r for c in d["changes"] for t in c["tests"] for r in t["newly_failing"]}
        self.assertIn("carol.diaz@contoso.example", newly)
        self.assertIn("svc-legacy-etl", newly)

    def test_same_run_has_no_drift(self):
        _, a = evaluate_example("baseline")
        self.assertEqual(compare(a, a)["changes"], [])


class AccessReview(unittest.TestCase):
    def rows(self, name):
        return {r["account"]: r for r in build_rows(load_environment(EX / name))}

    def test_flags(self):
        rows = self.rows("drifted")
        self.assertIn("STALE>90d", rows["carol.diaz@contoso.example"]["flags"])
        self.assertIn("STALE>90d", rows["carla.temp"]["flags"])
        self.assertIn("PRIVILEGED_IDLE>30d", rows["adm-bob.okafor@contoso.example"]["flags"])
        self.assertIn("PRIVILEGED_NO_MFA", rows["adm-frank.liu@contoso.example"]["flags"])
        self.assertIn("GUEST_PRIVILEGED",
                      rows["auditor_fabrikam.example#EXT#@contosoexample.onmicrosoft.com"]["flags"])
        self.assertNotIn("dan.kim@contoso.example", rows, "disabled accounts are not reviewed")
        self.assertEqual(rows["<root_account>"]["flags"], "", "an unused root user is the goal, not a finding")

    def test_worksheet_columns_and_blank_decisions(self):
        text = to_csv(build_rows(load_environment(EX / "baseline")))
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(list(rows[0].keys()), COLUMNS)
        self.assertTrue(all(r["decision"] == "" for r in rows))

    def test_review_check(self):
        rows = build_rows(load_environment(EX / "drifted"))
        self.assertFalse(check_completed(to_csv(rows))[0], "a blank worksheet is not a completed review")
        for r in rows:
            r.update(decision="keep", owner=r["owner"] or "it-ops@contoso.example", reviewer="priya.raman",
                     review_date="2026-12-03", justification="still required" if r["flags"] else "")
        self.assertTrue(check_completed(to_csv(rows))[0], check_completed(to_csv(rows))[1])
        flagged = next(r for r in rows if r["flags"])
        flagged["justification"] = ""
        ok, problems = check_completed(to_csv(rows))
        self.assertFalse(ok)
        self.assertIn("without justification", problems[0])


class CatalogAndDocs(unittest.TestCase):
    def test_catalog_valid_and_covers_twelve_controls(self):
        cat = load_catalog()
        self.assertEqual(len(cat["controls"]), 12)
        self.assertEqual(validate(cat), [])

    def test_every_check_is_used_by_the_catalog(self):
        from cee.checks import REGISTRY
        used = {t["check"] for c in load_catalog()["controls"] for t in c["tests"] if "check" in t}
        self.assertEqual(used, set(REGISTRY))

    def test_catalog_validation_catches_mistakes(self):
        bad = {"controls": [{"id": "AC-2", "title": "x", "tests": [
            {"id": "AC-3.x", "title": "t", "check": "nope"},
            {"id": "AC-2.y", "title": "t", "check": "aws_root_mfa", "manual": "also manual"}]}]}
        problems = " ".join(validate(bad))
        self.assertIn("must start with", problems)
        self.assertIn("unknown check", problems)
        self.assertIn("exactly one", problems)

    def test_coverage_doc_is_generated_not_hand_edited(self):
        self.assertEqual(DOC.read_text(encoding="utf-8"), generate(load_catalog()),
                         "docs/coverage.md is stale: run python -m cee coverage")


class Report(unittest.TestCase):
    def test_html_is_self_contained_and_escaped(self):
        _, r = evaluate_example("baseline")
        r["controls"][0]["tests"][0]["evidence"][0]["resource"] = "<script>alert(1)</script>"
        pack = {**r, "run_id": "x", "generated_at": "x", "snapshots": [], "run_log_head": "h"}
        html = to_html(pack)
        self.assertNotIn("<script", html)
        self.assertIn("&lt;script&gt;", html)
        for ext in ("http://", "https://", "<link", "src=", "@import", "url("):
            self.assertNotIn(ext, html)


class Cli(unittest.TestCase):
    def test_run_drift_verify_exit_codes(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        with unittest.mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(main(["run", str(EX / "baseline"), "--out", str(tmp / "a"),
                                   "--exceptions", str(EX / "exceptions.json")]), 1)
            self.assertEqual(main(["run", str(EX / "baseline"), "--out", str(tmp / "a"), "--exit-zero"]), 0)
            main(["run", str(EX / "drifted"), "--out", str(tmp / "b"), "--exit-zero"])
            self.assertEqual(main(["drift", str(tmp / "a" / "evidence.json"), str(tmp / "b" / "evidence.json")]), 1)
            self.assertEqual(main(["verify", str(tmp / "a"), "--snapshots", str(EX / "baseline")]), 0)
            self.assertEqual(main(["coverage", "--check"]), 0)


if __name__ == "__main__":
    unittest.main()
