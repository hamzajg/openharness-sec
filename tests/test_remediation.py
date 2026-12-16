"""test_remediation.py — remediation register + retest linkage (spec §6.12)."""

import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import findings as F
import remediation as R


class RemBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def set_status(self, fid, status, owner="Alice", due=None, note=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp),
                "--set", fid, "--status", status, "--owner", owner]
        if due:
            argv += ["--due", due]
        if note:
            argv += ["--note", note]
        return H.run(R.main, argv)

    def roadmap(self):
        return H.run(R.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--status"])

    def retest(self, fid, result, decision):
        return H.run(F.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--retest", fid,
                              "--result", result, "--decision", decision])


class TestSet(RemBase):
    def test_requires_existing_finding(self):
        rc, _, err = self.set_status("F-999-vul-x", "open")
        self.assertEqual(rc, 2)

    def test_requires_verified_finding(self):
        H.run(F.main, ["--engagement", self.name, "--repo-root", str(self.tmp),
                       "--new", "--id", "F-001-vul-test", "--type", "vul",
                       "--slug", "test"])
        rc, _, err = self.set_status("F-001-vul-test", "open")
        self.assertEqual(rc, 5)
        self.assertIn("verified", err)

    def test_bad_status_refused(self):
        H.verified_finding(self.name, self.tmp)
        rc, _, err = self.set_status("F-001-vul-test", "bogus")
        self.assertEqual(rc, 2)

    def test_owner_required(self):
        H.verified_finding(self.name, self.tmp)
        rc, _, _ = H.run(R.main, ["--engagement", self.name, "--repo-root",
                                  str(self.tmp), "--set", "F-001-vul-test",
                                  "--status", "open"])
        self.assertEqual(rc, 2)

    def test_stable_id_and_latest_wins(self):
        H.verified_finding(self.name, self.tmp)
        rc, out, err = self.set_status("F-001-vul-test", "open")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "R-001")
        rc, out, err = self.set_status("F-001-vul-test", "in-progress")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "R-001")  # stable R-NNN reused
        reg = C.load_remediation(self.eng)
        self.assertEqual(len(reg), 1)  # latest-per-id collapse
        self.assertEqual(reg[0]["status"], "in-progress")
        self.assertEqual(reg[0]["owner"], "Alice")

    def test_no_action_refused(self):
        rc, _, _ = H.run(R.main, ["--engagement", self.name,
                                  "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 2)


class TestPredicate(RemBase):
    def test_absent_register_passes(self):
        ok, _ = C.eval_predicate(self.eng, {}, "remediation:none-open")
        self.assertTrue(ok)

    def test_open_blocks_none_open(self):
        H.verified_finding(self.name, self.tmp)
        self.set_status("F-001-vul-test", "open")
        ok, detail = C.eval_predicate(self.eng, {}, "remediation:none-open")
        self.assertFalse(ok)
        self.assertIn("F-001-vul-test", detail)

    def test_resolved_clears(self):
        H.verified_finding(self.name, self.tmp)
        self.set_status("F-001-vul-test", "mitigated")
        ok, _ = C.eval_predicate(self.eng, {}, "remediation:none-open")
        self.assertTrue(ok)


class TestRetestLinkage(RemBase):
    def test_fixed_verdict_sets_fixed(self):
        did = H.verified_finding(self.name, self.tmp)
        self.set_status("F-001-vul-test", "open")
        rc, _, err = self.retest("F-001-vul-test", "fixed", did)
        self.assertEqual(rc, 0, err)
        self.assertEqual(C.load_remediation(self.eng)[0]["status"], "fixed")

    def test_still_vulnerable_reopens_and_flags_regression(self):
        did = H.verified_finding(self.name, self.tmp)
        self.set_status("F-001-vul-test", "fixed")
        rc, _, err = self.retest("F-001-vul-test", "still-vulnerable", did)
        self.assertEqual(rc, 0, err)
        reg = C.load_remediation(self.eng)
        self.assertEqual(reg[0]["status"], "open")
        self.assertTrue(reg[0].get("regression"))

    def test_no_register_line_is_noop(self):
        did = H.verified_finding(self.name, self.tmp)
        rc, _, err = self.retest("F-001-vul-test", "fixed", did)
        self.assertEqual(rc, 0, err)
        self.assertEqual(C.load_remediation(self.eng), [])


class TestRegisterIntegrity(RemBase):
    def test_manifest_hash_chain(self):
        H.verified_finding(self.name, self.tmp)
        self.set_status("F-001-vul-test", "open")
        self.set_status("F-001-vul-test", "fixed")
        p = C.remediation_manifest_path(self.eng)
        recs = C.read_chained(p)
        self.assertEqual(len(recs), 2)  # append-only, one line per update
        self.assertEqual(recs[1]["record"]["prev"],
                         C.chain_entry_hash(recs[0]["raw"]))
        ok, detail = C.verify_chained(p)
        self.assertTrue(ok, detail)


if __name__ == "__main__":
    unittest.main()
