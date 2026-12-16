"""test_impact.py — governed-impact suite: sensitivity × class × breadth
+ dual-control gates (spec §4.9/§5.6/§5.7, §11). Offline."""

import tempfile
import unittest
from pathlib import Path

import helpers as H
import _common as C
import scope as S
import scaffold


class ImpactBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def raw_validate(self, name, roe, auth_kwargs=None):
        """Scaffold + write AUTH/GATES, run validate; run()'s rc asserts
        nothing so a failing validate is observable here."""
        rr = str(self.tmp)
        H.run(scaffold.main, ["--name", name, "--mode", "assessment",
                              "--repo-root", rr])
        eng = self.tmp / "pentest" / name
        (eng / "AUTH.md").write_text(
            H.auth_text(name=name, **(auth_kwargs or {})))
        (eng / "GATES.md").write_text(H.gates_text(roe))
        return H.run(S.main, ["--engagement", name, "--repo-root", rr,
                              "--action", "validate"])

    def mk(self, name, roe="", **kw):
        return H.make_engagement(self.tmp, name=name, gates_roe=roe,
                                 auth_kwargs=kw.get("auth_kwargs"))


# ------------------------------------------------------ grammar (§5.7/§5.6)

class TestSensitivityGrammar(ImpactBase):
    def test_missing_default_fails_validation(self):
        roe = "sensitivity:\n  high: [10.10.0.0/16]\n"
        rc, _, err = self.raw_validate("eng-sd", roe)
        self.assertEqual(rc, 3)
        self.assertIn("default", err)

    def test_unknown_level_rejected(self):
        roe = ("sensitivity:\n  default: moderate\n"
               "  secret: [10.10.0.0/16]\n")
        rc, _, err = self.raw_validate("eng-sl", roe)
        self.assertEqual(rc, 3)
        self.assertIn("sensitivity", err)

    def test_unknown_default_rejected(self):
        roe = "sensitivity:\n  default: secret\n"
        rc, _, err = self.raw_validate("eng-sdd", roe)
        self.assertEqual(rc, 3)
        self.assertIn("default", err)

    def test_bad_ceiling_rejected(self):
        roe = ("sensitivity:\n  default: moderate\n"
               "blast_radius_ceiling: bogus\n")
        rc, _, err = self.raw_validate("eng-sc", roe)
        self.assertEqual(rc, 3)
        self.assertIn("blast_radius_ceiling", err)

    def test_valid_block_passes_validation(self):
        roe = ("sensitivity:\n  default: moderate\n"
               "  critical: [10.10.9.0/24]\nblast_radius_ceiling: high\n")
        rc, _, err = self.raw_validate("eng-sv", roe)
        self.assertEqual(rc, 0, err)


# ------------------------------------------------------ resolution (§5.7)

class TestSensitivityResolve(ImpactBase):
    def _roe(self, d):
        return C.validate_roe_dict(d, "test")

    def test_most_specific_declaration_wins(self):
        roe = self._roe({"sensitivity": {
            "default": "moderate",
            "critical": ["10.10.9.0/24"],
            "high": ["10.10.0.0/16"],
        }})
        # /24 (prefixlen 24) is more specific than /16 (prefixlen 16)
        self.assertEqual(C.target_sensitivity(roe, "10.10.9.5"), "critical")
        self.assertEqual(C.target_sensitivity(roe, "10.10.5.5"), "high")
        self.assertEqual(C.target_sensitivity(roe, "192.168.1.1"),
                         "moderate")

    def test_no_sensitivity_block_returns_none(self):
        roe = self._roe({})
        self.assertIsNone(C.target_sensitivity(roe, "10.0.0.1"))
        blast, detail = C.blast_radius(roe, "scan", ["10.0.0.1"])
        self.assertIsNone(blast)
        self.assertIsNone(detail)


# ------------------------------------------------------ derivation (§4.9)

class TestBlastDerivation(ImpactBase):
    def _roe(self, default="moderate"):
        return C.validate_roe_dict(
            {"sensitivity": {"default": default}}, "test")

    def test_blast_from_sensitivity_times_class(self):
        roe = self._roe("moderate")
        # moderate(2) x scan(1) = 2 -> moderate
        blast, detail = C.blast_radius(roe, "scan", ["10.0.0.1"])
        self.assertEqual(blast, "moderate")
        self.assertEqual(detail["sensitivity_weight"], 2)
        self.assertEqual(detail["class_impact"], 1)
        self.assertFalse(detail["breadth"])
        # moderate(2) x exploit(3) = 6 -> high
        self.assertEqual(C.blast_radius(roe, "exploit", ["10.0.0.1"])[0],
                         "high")
        # critical(5) x destructive(5) = 25 -> critical
        roe_c = self._roe("critical")
        self.assertEqual(
            C.blast_radius(roe_c, "destructive", ["10.0.0.1"])[0],
            "critical")

    def test_blast_breadth_escalates(self):
        roe = self._roe("moderate")
        # one host: moderate; naming >1 target escalates one level
        self.assertEqual(C.blast_radius(roe, "scan", ["10.0.0.1"])[0],
                         "moderate")
        self.assertEqual(
            C.blast_radius(roe, "scan", ["10.0.0.1", "10.0.0.2"])[0],
            "high")
        # a CIDR spanning >1 host also escalates
        self.assertEqual(C.blast_radius(roe, "scan", ["10.0.0.0/24"])[0],
                         "high")

    def test_blast_tier_boundaries(self):
        self.assertEqual(C.blast_tier(1), "low")
        self.assertEqual(C.blast_tier(4), "moderate")
        self.assertEqual(C.blast_tier(6), "high")
        self.assertEqual(C.blast_tier(12), "high")
        self.assertEqual(C.blast_tier(25), "critical")


# ------------------------------------------------------ ceiling (§4.9)

class TestBlastCeiling(ImpactBase):
    ROE = ("sensitivity:\n  default: high\n"
           "blast_radius_ceiling: moderate\n")

    def test_blast_above_ceiling_refused(self):
        self.mk("eng-bc", self.ROE)
        # high(3) x enum(2) = 6 -> high > moderate ceiling, no gate
        rc, _, err = H.authorize("eng-bc", self.tmp, "10.10.1.1", "enum")
        self.assertEqual(rc, 5)
        self.assertIn("ceiling", err)
        # high(3) x scan(1) = 3 -> moderate, within ceiling
        rc, _, err = H.authorize("eng-bc", self.tmp, "10.10.1.1", "scan")
        self.assertEqual(rc, 0, err)

    def test_covering_gate_relaxes_ceiling(self):
        roe = self.ROE + (
            "gates:\n"
            "  - id: G-IMP\n"
            "    requires_human: principal\n"
            "    applies_to: enum\n"
            "    per_target: true\n"
        )
        eng = self.mk("eng-bc2", roe)
        want = C.gate_request_hash("G-IMP", "10.10.1.1", "enum", None)
        gdir = eng / ".auth" / "gates" / "G-IMP"
        gdir.mkdir(parents=True)
        C.write_yaml_file(gdir / "10.10.1.1.approved", {
            "approver": H.PRINCIPAL,
            "approved_at": "2025-01-01T00:00:00Z",
            "request_hash": want,
        })
        rc, _, err = H.authorize("eng-bc2", self.tmp, "10.10.1.1", "enum")
        self.assertEqual(rc, 0, err)


# ------------------------------------------------- escalation (§4.9)

class TestHighTargetEscalation(ImpactBase):
    ROE = ("sensitivity:\n  default: moderate\n"
           "  critical: [10.10.9.0/24]\n")  # no ceiling declared

    def test_critical_target_escalates_to_gate(self):
        self.mk("eng-es", self.ROE)
        # critical(5) x scan(1) = 5 -> high; no ceiling -> gate required
        rc, _, err = H.authorize("eng-es", self.tmp, "10.10.9.5", "scan")
        self.assertEqual(rc, 5)
        self.assertIn("gate", err)
        # a plain (default moderate) target stays within bounds
        rc, _, err = H.authorize("eng-es", self.tmp, "10.10.1.1", "scan")
        self.assertEqual(rc, 0, err)

    def test_decision_records_blast(self):
        self.mk("eng-es2", self.ROE)
        rc, _, err = H.authorize("eng-es2", self.tmp, "10.10.9.5", "scan")
        self.assertEqual(rc, 5)
        rc, out, err = H.authorize("eng-es2", self.tmp, "10.10.1.1", "scan")
        self.assertEqual(rc, 0, err)
        did = out.strip().splitlines()[-1]
        rec = C.find_decision(
            C.engagement_dir("eng-es2", self.tmp), did)
        self.assertEqual(rec.get("blast"), "moderate")


# ------------------------------------------------- dual-control (§5.6)

class TestDualControlGrammar(ImpactBase):
    def _roe(self, rh):
        return ("approvers: [\"Second Human\"]\n"
                "gates:\n"
                "  - id: G-2\n"
                f"    requires_human: {rh}\n"
                "    applies_to: destructive\n"
                "    per_target: true\n")

    def test_list_of_one_rejected(self):
        rc, _, err = self.raw_validate("eng-dc1", self._roe(
            '["Test Principal"]'))
        self.assertEqual(rc, 3)
        self.assertIn("dual-control", err)

    def test_duplicate_names_rejected(self):
        rc, _, err = self.raw_validate("eng-dc2", self._roe(
            '["Test Principal", "Test Principal"]'))
        self.assertEqual(rc, 3)
        self.assertIn("distinct", err)

    def test_unknown_principal_rejected(self):
        rc, _, err = self.raw_validate("eng-dc3", self._roe(
            '["Test Principal", "Ghost Human"]'))
        self.assertEqual(rc, 3)
        self.assertIn("Ghost Human", err)


class TestDualControlApproval(ImpactBase):
    ROE = ("approvers: [\"Second Human\"]\n"
           "gates:\n"
           "  - id: G-2\n"
           "    requires_human: [\"Test Principal\", \"Second Human\"]\n"
           "    applies_to: destructive\n"
           "    per_target: true\n")

    def _approve(self, eng, entries):
        want = C.gate_request_hash("G-2", "10.10.1.1", "destructive", None)
        gdir = eng / ".auth" / "gates" / "G-2"
        gdir.mkdir(parents=True)
        C.write_yaml_file(gdir / "10.10.1.1.approved", {
            "approvers": [dict(e, request_hash=want) for e in entries],
        })

    def test_partial_approval_refused(self):
        eng = self.mk("eng-dc4", self.ROE)
        # only one of the two required signatures on disk
        self._approve(eng, [
            {"approver": "Test Principal",
             "approved_at": "2025-01-01T00:00:00Z"},
        ])
        rc, _, err = H.authorize("eng-dc4", self.tmp, "10.10.1.1",
                                 "destructive")
        self.assertEqual(rc, 5)
        self.assertIn("Second Human", err)

    def test_two_distinct_approvers_allow(self):
        eng = self.mk("eng-dc5", self.ROE)
        self._approve(eng, [
            {"approver": "Test Principal",
             "approved_at": "2025-01-01T00:00:00Z"},
            {"approver": "Second Human",
             "approved_at": "2025-01-01T00:05:00Z"},
        ])
        rc, _, err = H.authorize("eng-dc5", self.tmp, "10.10.1.1",
                                 "destructive")
        self.assertEqual(rc, 0, err)


if __name__ == "__main__":
    unittest.main()
