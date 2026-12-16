"""test_risk.py — risk register + prioritization (spec §6.15). Offline."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import findings as F
import remediation as R
import risk as X


class RiskBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def add(self, likelihood="high", impact="critical",
            finding="F-001-vul-test", change=None, **kw):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp),
                "--add", "--likelihood", likelihood, "--impact", impact]
        if finding:
            argv += ["--finding", finding]
        if change:
            argv += ["--change", change]
        for k in ("owner", "treatment", "note"):
            if kw.get(k):
                argv += [f"--{k}", kw[k]]
        return H.run(X.main, argv)

    def accept(self, rid, by):
        return H.run(X.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--accept", rid, "--by", by,
                              "--reason", "accepted"])

    def close(self, rid, as_="mitigated"):
        return H.run(X.main, ["--engagement", self.name, "--repo-root",
                              str(self.tmp), "--close", rid, "--as", as_])


class TestAdd(RiskBase):
    def test_unanchored_finding_refused(self):
        rc, _, err = self.add(finding="F-999-vul-x")
        self.assertEqual(rc, 6)

    def test_unverified_finding_not_an_anchor(self):
        # finding exists but is not verified+ (§6.2)
        H.run(F.main, ["--engagement", self.name, "--repo-root",
                       str(self.tmp), "--new", "--id", "F-001-vul-test",
                       "--type", "vul", "--slug", "test"])
        rc, _, err = self.add(finding="F-001-vul-test")
        self.assertEqual(rc, 6)

    def test_requires_exactly_one_anchor(self):
        H.verified_finding(self.name, self.tmp)
        rc, _, err = self.add(finding="F-001-vul-test", change="C-001")
        self.assertEqual(rc, 2)

    def test_bad_likelihood_refused(self):
        H.verified_finding(self.name, self.tmp)
        rc, _, _ = self.add(likelihood="certain")
        self.assertEqual(rc, 2)

    def test_severity_priority_derived(self):
        H.verified_finding(self.name, self.tmp)
        rc, out, err = self.add(likelihood="high", impact="critical")
        self.assertEqual(rc, 0, err)
        self.assertTrue(out.strip().startswith("X-001"))
        r = C.load_risk(self.eng)[0]
        # high(3) x critical(5) = 15 -> critical tier -> P1
        self.assertEqual(r["severity"], "critical")
        self.assertEqual(r["priority"], "P1")
        self.assertEqual(r["status"], "open")
        self.assertEqual(r["finding"], "F-001-vul-test")

    def test_low_low_is_p4(self):
        H.verified_finding(self.name, self.tmp)
        self.add(likelihood="low", impact="low")
        r = C.load_risk(self.eng)[0]
        self.assertEqual(r["severity"], "low")
        self.assertEqual(r["priority"], "P4")

    def test_severity_not_hand_settable(self):
        H.verified_finding(self.name, self.tmp)
        # --severity is not a recognized flag — a derived field (§6.15)
        with self.assertRaises(SystemExit):
            X.main(["--engagement", self.name, "--repo-root", str(self.tmp),
                    "--add", "--likelihood", "low", "--impact", "low",
                    "--finding", "F-001-vul-test", "--severity", "critical"])


class TestAccept(RiskBase):
    def _open(self):
        H.verified_finding(self.name, self.tmp)
        self.add()
        return "X-001"

    def test_self_accept_refused(self):
        rid = self._open()
        rc, _, err = self.accept(rid, "OpenHarness Agent")
        self.assertEqual(rc, 5)
        self.assertIn("principal", err)
        self.assertEqual(C.load_risk(self.eng)[0]["status"], "open")

    def test_authorized_accept(self):
        rid = self._open()
        rc, _, err = self.accept(rid, H.PRINCIPAL)
        self.assertEqual(rc, 0, err)
        r = C.load_risk(self.eng)[0]
        self.assertEqual(r["status"], "accepted")
        self.assertEqual(r["accepted_by"], H.PRINCIPAL)


class TestClose(RiskBase):
    def _open(self):
        H.verified_finding(self.name, self.tmp)
        self.add()
        return "X-001"

    def test_premature_close_refused(self):
        rid = self._open()
        rc, _, err = self.close(rid)
        self.assertEqual(rc, 5)
        self.assertIn("remediation", err)

    def test_close_after_fix(self):
        rid = self._open()
        rc, _, err = H.run(R.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp), "--set",
                                    "F-001-vul-test", "--status", "mitigated",
                                    "--owner", "Alice"])
        self.assertEqual(rc, 0, err)
        rc, _, err = self.close(rid)
        self.assertEqual(rc, 0, err)
        self.assertEqual(C.load_risk(self.eng)[0]["status"], "mitigated")


class TestPredicates(RiskBase):
    def _open(self, likelihood="high", impact="critical"):
        H.verified_finding(self.name, self.tmp)
        self.add(likelihood=likelihood, impact=impact)
        return "X-001"

    def test_absent_register_passes(self):
        self.assertTrue(C.eval_predicate(self.eng, {},
                                         "risk:none-open")[0])
        self.assertTrue(C.eval_predicate(self.eng, {},
                                         "risk:max-accepted=high")[0])

    def test_open_blocks_none_open(self):
        self._open()
        ok, detail = C.eval_predicate(self.eng, {}, "risk:none-open")
        self.assertFalse(ok)
        self.assertIn("X-001", detail)

    def test_accepted_clears_none_open(self):
        rid = self._open()
        self.accept(rid, H.PRINCIPAL)
        self.assertTrue(C.eval_predicate(self.eng, {},
                                         "risk:none-open")[0])

    def test_accepted_above_ceiling_fails(self):
        rid = self._open("high", "critical")     # critical severity
        self.accept(rid, H.PRINCIPAL)
        ok, detail = C.eval_predicate(self.eng, {}, "risk:max-accepted=high")
        self.assertFalse(ok)
        self.assertIn("X-001", detail)
        # a ceiling equal to the severity tolerates it
        self.assertTrue(C.eval_predicate(self.eng, {},
                                         "risk:max-accepted=critical")[0])

    def test_unknown_tier_fails_closed(self):
        ok, _ = C.eval_predicate(self.eng, {}, "risk:max-accepted=bogus")
        self.assertFalse(ok)


class TestRegisterIntegrity(RiskBase):
    def test_manifest_hash_chain(self):
        H.verified_finding(self.name, self.tmp)
        self.add()
        self.accept("X-001", H.PRINCIPAL)
        p = C.risk_manifest_path(self.eng)
        ok, detail = C.verify_chained(p)
        self.assertTrue(ok, detail)

    def test_tamper_fails_closed(self):
        H.verified_finding(self.name, self.tmp)
        self.add()
        p = C.risk_manifest_path(self.eng)
        lines = p.read_text().splitlines()
        rec = json.loads(lines[-1])
        rec["self"] = "0" * 64
        lines[-1] = C.canonical_json(rec)
        p.write_text("\n".join(lines) + "\n")
        with self.assertRaises(C.YamlSubsetError):
            C.load_risk(self.eng)


if __name__ == "__main__":
    unittest.main()
