"""test_roe.py — ROE grammar + enforcement suite (spec §11)."""

import json
import unittest
from pathlib import Path

import helpers as H
import _common as C
import scope as S
import oracle
import runtool


class RoeBase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def mk(self, name, roe="", **kw):
        return H.make_engagement(self.tmp, name=name, gates_roe=roe,
                                 auth_kwargs=kw.pop("auth_kwargs", None))


class TestFailClosed(RoeBase):
    def test_no_roe_section_denies_active(self):
        # GATES.md without ## ROE -> everything except passive denied
        import scaffold
        rr = str(self.tmp)
        H.run(scaffold.main, ["--name", "eng-noroe", "--mode",
                              "assessment", "--repo-root", rr])
        eng = self.tmp / "pentest" / "eng-noroe"
        (eng / "AUTH.md").write_text(H.auth_text(name="eng-noroe"))
        (eng / "GATES.md").write_text("# GATES.md\n\n(no ROE section)\n")
        rc, _, _ = H.run(S.main, ["--engagement", "eng-noroe",
                                  "--repo-root", rr, "--action",
                                  "validate"])
        self.assertEqual(rc, 0)
        rc, _, err = H.authorize("eng-noroe", self.tmp, "10.10.1.1",
                                 "scan")
        self.assertEqual(rc, 5, err)
        rc, _, _ = H.authorize("eng-noroe", self.tmp, "10.10.1.1",
                               "passive")
        self.assertEqual(rc, 0)

    def test_unknown_roe_key_rejected(self):
        # 2.1.0: validate parses the ROE, so a typo fails closed at
        # validation (exit 3) rather than surviving to authorize (§5.1).
        import scaffold
        roe = "denied_classs: [scan]\n"  # typo
        rr = str(self.tmp)
        H.run(scaffold.main, ["--name", "eng-badkey", "--mode",
                              "assessment", "--repo-root", rr])
        eng = self.tmp / "pentest" / "eng-badkey"
        (eng / "AUTH.md").write_text(H.auth_text(name="eng-badkey"))
        (eng / "GATES.md").write_text(H.gates_text(roe))
        rc, _, err = H.run(S.main, ["--engagement", "eng-badkey",
                                    "--repo-root", rr, "--action",
                                    "validate"])
        self.assertEqual(rc, 3)
        self.assertIn("unknown ROE", err)

    def test_denied_class(self):
        self.mk("eng-dc", "denied_classes: [scan]\n")
        rc, _, err = H.authorize("eng-dc", self.tmp, "10.10.1.1", "scan")
        self.assertEqual(rc, 5)

    def test_destructive_never_implied(self):
        self.mk("eng-destr", "")
        rc, _, err = H.authorize("eng-destr", self.tmp, "10.10.1.1",
                                 "destructive")
        self.assertEqual(rc, 5)
        self.assertIn("gate", err)


class TestGates(RoeBase):
    ROE_GATE = """gates:
  - id: G-1
    requires_human: "Test Principal"
    applies_to: destructive
    per_target: true
"""

    def test_destructive_without_approval_refused(self):
        self.mk("eng-gate", self.ROE_GATE)
        rc, _, err = H.authorize("eng-gate", self.tmp, "10.10.1.1",
                                 "destructive")
        self.assertEqual(rc, 5)
        self.assertIn("G-1", err)

    def test_destructive_with_disk_approval(self):
        eng = self.mk("eng-gate2", self.ROE_GATE)
        want = C.gate_request_hash("G-1", "10.10.1.1", "destructive",
                                   None)
        gdir = eng / ".auth" / "gates" / "G-1"
        gdir.mkdir(parents=True)
        C.write_yaml_file(gdir / "10.10.1.1.approved", {
            "approver": "Test Principal",
            "approved_at": "2025-01-01T00:00:00Z",
            "request_hash": want,
        })
        rc, out, err = H.authorize("eng-gate2", self.tmp, "10.10.1.1",
                                   "destructive")
        self.assertEqual(rc, 0, err)

    def test_gate_hash_mismatch_refused(self):
        eng = self.mk("eng-gate3", self.ROE_GATE)
        gdir = eng / ".auth" / "gates" / "G-1"
        gdir.mkdir(parents=True)
        C.write_yaml_file(gdir / "10.10.1.1.approved", {
            "approver": "Test Principal",
            "approved_at": "2025-01-01T00:00:00Z",
            "request_hash": "0" * 64,
        })
        rc, _, _ = H.authorize("eng-gate3", self.tmp, "10.10.1.1",
                               "destructive")
        self.assertEqual(rc, 5)

    def test_per_target_consumed_per_target(self):
        eng = self.mk("eng-gate4", self.ROE_GATE)
        want = C.gate_request_hash("G-1", "10.10.1.2", "destructive",
                                   None)
        gdir = eng / ".auth" / "gates" / "G-1"
        gdir.mkdir(parents=True)
        C.write_yaml_file(gdir / "10.10.1.2.approved", {
            "approver": "Test Principal",
            "approved_at": "2025-01-01T00:00:00Z",
            "request_hash": want,
        })
        # approved for .2 but not .3
        rc, _, _ = H.authorize("eng-gate4", self.tmp, "10.10.1.2",
                               "destructive")
        self.assertEqual(rc, 0)
        rc, _, _ = H.authorize("eng-gate4", self.tmp, "10.10.1.3",
                               "destructive")
        self.assertEqual(rc, 5)


class TestRateQuietNoise(RoeBase):
    def test_rate_limit_conversion(self):
        self.assertAlmostEqual(
            C.rate_limit_per_second("max 100 requests/minute per host"),
            100 / 60)
        self.assertAlmostEqual(
            C.rate_limit_per_second("max 10 connections/second"), 10.0)
        self.assertIsNone(C.rate_limit_per_second("no limit here"))

    def test_rate_limit_recorded_in_run_meta(self):
        self.mk("eng-rl", "rate_limit:\n  passive: max 60 requests/second\n")
        rc, out, _ = H.authorize("eng-rl", self.tmp, "127.0.0.1",
                                 "passive", tool="true")
        did = out.strip().splitlines()[-1]
        rc, _, _ = H.run(runtool.main,
                         ["--engagement", "eng-rl",
                          "--repo-root", str(self.tmp),
                          "--decision", did, "--", "true"])
        self.assertEqual(rc, 0)
        metas = list((self.tmp / "pentest" / "eng-rl" / ".auth"
                      / "runs" / did).glob("*/meta.json"))
        meta = json.loads(metas[0].read_text())
        self.assertEqual(meta["rate_per_second"], 60.0)

    def test_quiet_hours(self):
        # quiet_hours covering 2026-06-01 12:00 local? Use --now and a
        # window that definitely contains it: 00:00-23:59
        self.mk("eng-qh", "quiet_hours: 00:00-23:59\n")
        rc, _, err = H.authorize("eng-qh", self.tmp, "10.10.1.1", "scan",
                                 now="2026-06-01T12:00:00")
        self.assertEqual(rc, 4)
        rc, _, _ = H.authorize("eng-qh", self.tmp, "10.10.1.1", "passive",
                               now="2026-06-01T12:00:00")
        self.assertEqual(rc, 0)

    def test_noise_ceiling_cooldown(self):
        self.mk("eng-noise", "noise_ceiling: low\n")  # low = 20/hour
        for i in range(20):
            rc, _, err = H.authorize("eng-noise", self.tmp,
                                     f"10.10.{i // 250}.{i % 250}",
                                     "scan")
            self.assertEqual(rc, 0, f"iter {i}: {err}")
        rc, _, err = H.authorize("eng-noise", self.tmp, "10.10.9.9",
                                 "scan")
        self.assertEqual(rc, 5)
        self.assertIn("noise", err)


class TestDeniedActions(RoeBase):
    def test_denied_action_keyword(self):
        self.mk("eng-da", 'denied_actions: ["password spraying"]\n')
        rc, _, err = H.authorize("eng-da", self.tmp, "10.10.1.1", "enum",
                                 tool="hydra password spraying")
        self.assertEqual(rc, 5)
        self.assertIn("password spraying", err)

    def test_denied_action_mitre_id(self):
        self.mk("eng-mitre", 'denied_actions: ["T1499"]\n')
        rc, _, err = H.authorize("eng-mitre", self.tmp, "10.10.1.1",
                                 "exploit", tool="T1499-endpoint-dos")
        # keyword words of "T1499" -> re_split_words gives ['t1499']
        # len>2 and in haystack -> match
        self.assertEqual(rc, 5)


if __name__ == "__main__":
    unittest.main()
