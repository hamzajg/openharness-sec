"""test_detection.py — detection/evasion calibration ledger (spec §6.13)."""

import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import detection as D


class DetBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def set_cal(self, fid, expected="evaded", telemetry="edr", decision=None,
                technique=None, target=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp),
                "--set", fid, "--expected", expected,
                "--telemetry", telemetry, "--decision", decision or ""]
        if technique:
            argv += ["--technique", technique]
        if target:
            argv += ["--target", target]
        return H.run(D.main, argv)

    def observe(self, oid, observed, decision):
        return H.run(D.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--observe", oid,
                              "--observed", observed, "--decision", decision])


class TestSet(DetBase):
    def test_requires_finding(self):
        did = H.verified_finding(self.name, self.tmp)
        rc, _, err = self.set_cal("F-999-vul-x", decision=did)
        self.assertEqual(rc, 2)

    def test_requires_allowed_decision(self):
        H.verified_finding(self.name, self.tmp)
        rc, _, err = self.set_cal("F-001-vul-test", decision="d-9999")
        self.assertEqual(rc, 5)
        self.assertIn("authorize", err)

    def test_bad_expected_refused(self):
        did = H.verified_finding(self.name, self.tmp)
        rc, _, _ = self.set_cal("F-001-vul-test", expected="bogus",
                                decision=did)
        self.assertEqual(rc, 2)

    def test_bad_telemetry_refused(self):
        did = H.verified_finding(self.name, self.tmp)
        rc, _, _ = self.set_cal("F-001-vul-test", telemetry="bogus",
                                decision=did)
        self.assertEqual(rc, 2)

    def test_record_ok(self):
        did = H.verified_finding(self.name, self.tmp)
        rc, out, err = self.set_cal("F-001-vul-test", technique="T1190",
                                    target="10.10.1.1", decision=did)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "D-001")
        d = C.load_detections(self.eng)[0]
        self.assertEqual(d["expected"], "evaded")
        self.assertEqual(d["telemetry"], "edr")
        self.assertEqual(d["observed"], "unknown")


class TestObserve(DetBase):
    def test_unknown_calibration(self):
        did = H.verified_finding(self.name, self.tmp)
        rc, _, err = self.observe("D-999", "alert", did)
        self.assertEqual(rc, 2)

    def test_observe_updates_and_collapses(self):
        did = H.verified_finding(self.name, self.tmp)
        self.set_cal("F-001-vul-test", decision=did)
        rc, _, err = self.observe("D-001", "alert", did)
        self.assertEqual(rc, 0, err)
        dets = C.load_detections(self.eng)
        self.assertEqual(len(dets), 1)  # latest-per-id collapse
        self.assertEqual(dets[0]["observed"], "alert")

    def test_observe_bad_value(self):
        did = H.verified_finding(self.name, self.tmp)
        self.set_cal("F-001-vul-test", decision=did)
        rc, _, _ = self.observe("D-001", "maybe", did)
        self.assertEqual(rc, 2)

    def test_observe_requires_decision(self):
        did = H.verified_finding(self.name, self.tmp)
        self.set_cal("F-001-vul-test", decision=did)
        rc, _, _ = self.observe("D-001", "alert", "d-9999")
        self.assertEqual(rc, 5)


class TestPredicate(DetBase):
    def test_absent_ledger_passes(self):
        ok, _ = C.eval_predicate(self.eng, {}, "detections:all-calibrated")
        self.assertTrue(ok)

    def test_uncalibrated_reproduced_blocks(self):
        H.verified_finding(self.name, self.tmp)  # reproduced tier
        ok, detail = C.eval_predicate(self.eng, {}, "detections:all-calibrated")
        self.assertFalse(ok)
        self.assertIn("F-001-vul-test", detail)

    def test_calibrated_clears(self):
        did = H.verified_finding(self.name, self.tmp)
        self.set_cal("F-001-vul-test", decision=did)
        ok, _ = C.eval_predicate(self.eng, {}, "detections:all-calibrated")
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
