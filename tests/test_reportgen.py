"""test_reportgen.py — compilation suite (spec §11)."""

import hashlib
import unittest
from pathlib import Path

import helpers as H
import _common as C
import findings as F
import reportgen
import assets as A
import changes as CH
import remediation as REM
import creds as K
import risk as RISK
import scope as S


class ReportBase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()

    def make_reported_finding(self, fid="F-001-vul-sqli", sev="high"):
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp), "--new",
                       "--id", fid, "--type", "vul", "--severity", sev,
                       "--slug", fid.split("-", 2)[-1]])
        p = self.eng / "findings" / fid / "finding.md"
        p.write_text(
            f"# {fid} [vul/{sev}] test\n\n## Summary\n\ns\n\n"
            "## Evidence\n\n- E-001 — decision d-0001\n\n"
            "## Reproduction\n\n1. step\n\n## Impact\n\ni\n\n"
            "## Remediation\n\nr\n\n## MITRE\n\n- T1190\n\n"
            "## Detection\n\nalert on union-based sqli\n")
        rc, out, _ = H.authorize(self.name, self.tmp, "10.10.1.1",
                                 "scan", tool="nmap")
        did = out.strip().splitlines()[-1]
        ev = self.tmp / "e.bin"
        ev.write_text("artifact")
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", fid,
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", self.name,
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", fid])

    def build(self, extra=None):
        argv = ["--engagement", self.name, "--repo-root", str(self.tmp)]
        if extra:
            argv += extra
        return H.run(reportgen.main, argv)

    def set_roe(self, roe):
        (self.eng / "GATES.md").write_text(H.gates_text(roe))
        rc, _, err = H.run(S.main, ["--engagement", self.name,
                                    "--repo-root", str(self.tmp),
                                    "--action", "validate"])
        self.assertEqual(rc, 0, err)


class TestBuild(ReportBase):
    def test_untraceable_claim_fails(self):
        self.make_reported_finding()
        narr = self.tmp / "narr.md"
        narr.write_text("The attacker definitely popped the domain "
                        "controller via golden ticket.\n")
        rc, _, err = self.build(["--narrative", str(narr)])
        self.assertEqual(rc, 1)
        self.assertIn("citation", err)

    def test_traceable_narrative_ok(self):
        self.make_reported_finding()
        narr = self.tmp / "narr.md"
        narr.write_text("Chain step d-0001 confirmed F-001-vul-sqli "
                        "exploitable.\n")
        rc, _, err = self.build(["--narrative", str(narr)])
        self.assertEqual(rc, 0, err)

    def test_deterministic_rebuild(self):
        self.make_reported_finding()
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        p = self.eng / "report" / "report-assessment.md"
        h1 = hashlib.sha256(p.read_bytes()).hexdigest()
        # second build — findings already 'reported', doc must be identical
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        h2 = hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertEqual(h1, h2)

    def test_skeleton_order(self):
        self.make_reported_finding()
        rc, _, _ = self.build()
        doc = (self.eng / "report" / "report-assessment.md") \
            .read_text()
        order = ["## Executive summary", "## Scope & authorization",
                 "## Methodology", "## Findings",
                 "## What was NOT tested", "## Remediation roadmap",
                 "## Appendix"]
        pos = [doc.index(s) for s in order]
        self.assertEqual(pos, sorted(pos))

    def test_not_tested_present(self):
        self.make_reported_finding()
        rc, _, _ = self.build()
        doc = (self.eng / "report" / "report-assessment.md") \
            .read_text()
        self.assertIn("## What was NOT tested", doc)

    def test_manifest_written(self):
        self.make_reported_finding()
        rc, _, _ = self.build()
        man = C.read_yaml_file(self.eng / "report" / "manifest.yaml")
        self.assertEqual(man["output"], "report-assessment.md")
        self.assertTrue(man["output_sha256"])
        self.assertEqual(man["redaction_preflight"], "pass")
        ids = [f["id"] for f in man["findings"]]
        self.assertIn("F-001-vul-sqli", ids)

    def test_reported_state_promotion(self):
        self.make_reported_finding()
        self.build()
        state = (self.eng / "findings" / "F-001-vul-sqli" / "state") \
            .read_text().strip()
        self.assertEqual(state, "reported")

    def test_bounty_requires_platform(self):
        eng = H.make_engagement(self.tmp, name="eng-bounty",
                                mode="bounty")
        rc, _, err = H.run(reportgen.main,
                           ["--engagement", "eng-bounty",
                            "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 2)
        self.assertIn("platform", err)

    def test_bounty_uses_template(self):
        eng = H.make_engagement(self.tmp, name="eng-bounty2",
                                mode="bounty")
        # need a reported finding in eng-bounty2 — build minimal
        H.run(F.main, ["--engagement", "eng-bounty2",
                       "--repo-root", str(self.tmp), "--new",
                       "--id", "F-001-vul-xss", "--type", "vul",
                       "--severity", "medium", "--slug", "xss"])
        p = eng / "findings" / "F-001-vul-xss" / "finding.md"
        p.write_text("# F-001 [vul/medium] xss\n\n## Summary\n\ns\n\n"
                     "## Evidence\n\n- E-001\n\n## Reproduction\n\n1\n\n"
                     "## Impact\n\ni\n\n## Remediation\n\nr\n\n"
                     "## MITRE\n\n- T1059\n\n## Detection\n\nd\n")
        rc, out, _ = H.authorize("eng-bounty2", self.tmp, "10.10.1.1",
                                 "scan", tool="nmap")
        did = out.strip().splitlines()[-1]
        ev = self.tmp / "e.bin"
        ev.write_text("x")
        H.run(F.main, ["--engagement", "eng-bounty2",
                       "--repo-root", str(self.tmp),
                       "--add-evidence", "--finding", "F-001-vul-xss",
                       "--decision", did, "--tool", "nmap",
                       "--file", str(ev)])
        H.run(F.main, ["--engagement", "eng-bounty2",
                       "--repo-root", str(self.tmp),
                       "--verify", "--id", "F-001-vul-xss"])
        rc, _, err = H.run(reportgen.main,
                           ["--engagement", "eng-bounty2",
                            "--repo-root", str(self.tmp),
                            "--platform", "hackerone"])
        self.assertEqual(rc, 0, err)
        doc = (eng / "report" / "report-bounty-hackerone.md").read_text()
        self.assertIn("HackerOne", doc)
        self.assertIn("F-001-vul-xss", doc)

    def test_tampered_log_blocks_build(self):
        self.make_reported_finding()
        log = self.eng / ".auth" / "decisions.log"
        lines = log.read_text().splitlines()
        lines[0] = lines[0][:-2] + "00"
        log.write_text("\n".join(lines) + "\n")
        rc, _, err = self.build()
        self.assertEqual(rc, 1)
        self.assertIn("integrity", err)

    def _discover(self, target, cls="scan", tool="nmap"):
        rc, out, err = H.authorize(self.name, self.tmp, "10.10.1.1", cls,
                                   tool=tool)
        self.assertEqual(rc, 0, err)
        did = out.strip().splitlines()[-1]
        rc, _, err = H.run(A.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--discover", "--target",
                                    target, "--decision", did])
        self.assertEqual(rc, 0, err)

    def test_scope_drift_sections_present_and_ordered(self):
        self.make_reported_finding()
        self._discover("10.10.1.1")
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        doc = (self.eng / "report" / "report-assessment.md").read_text()
        self.assertIn("## Scope drift", doc)
        self.assertIn("## Target changes and cleanup", doc)
        self.assertIn("A-001", doc)
        order = ["## What was NOT tested", "## Scope drift",
                 "## Target changes and cleanup", "## Remediation roadmap"]
        pos = [doc.index(s) for s in order]
        self.assertEqual(pos, sorted(pos))

    def test_unadjudicated_drift_refuses_report(self):
        self.make_reported_finding()
        self._discover("172.16.0.1")
        rc, _, err = self.build()
        self.assertEqual(rc, 5)
        self.assertIn("scope-drift", err)

    def test_open_change_refuses_report(self):
        self.make_reported_finding()
        rc, out, err = H.authorize(self.name, self.tmp, "10.10.1.1",
                                   "exploit")
        self.assertEqual(rc, 0, err)
        did = out.strip().splitlines()[-1]
        rc, _, err = H.run(CH.main, ["--engagement", self.name,
                                     "--repo-root", str(self.tmp),
                                     "--record", "--target", "10.10.1.1",
                                     "--kind", "file", "--decision", did,
                                     "--revert-plan", "rm x"])
        self.assertEqual(rc, 0, err)
        rc, _, err = self.build()
        self.assertEqual(rc, 5)
        self.assertIn("open tester-introduced", err)


class TestAssuranceSections(ReportBase):
    """§7.5 — reproduction / roadmap / detection / credentials sections."""

    def test_reproduction_and_creds_sections_present(self):
        self.make_reported_finding()
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        doc = (self.eng / "report" / "report-assessment.md").read_text()
        self.assertIn("## Reproduction", doc)
        self.assertIn("## Credential custody", doc)

    def test_roadmap_not_retested_by_default(self):
        self.make_reported_finding()
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        doc = (self.eng / "report" / "report-assessment.md").read_text()
        self.assertIn("not-retested", doc)

    def test_roadmap_shows_register_status(self):
        self.make_reported_finding()
        rc, _, err = H.run(REM.main, ["--engagement", self.name,
                                      "--repo-root", str(self.tmp),
                                      "--set", "F-001-vul-sqli",
                                      "--status", "in-progress",
                                      "--owner", "Bob"])
        self.assertEqual(rc, 0, err)
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        doc = (self.eng / "report" / "report-assessment.md").read_text()
        self.assertIn("in-progress", doc)
        self.assertIn("Bob", doc)

    def test_live_credential_refuses_report(self):
        self.make_reported_finding()
        rc, out, _ = H.authorize(self.name, self.tmp, "10.10.1.1", "scan")
        did = out.strip().splitlines()[-1]
        rc, _, err = H.run(K.main, ["--engagement", self.name, "--repo-root",
                                    str(self.tmp), "--register", "--kind",
                                    "token", "--binding", "10.10.1.1",
                                    "--source-decision", did, "--value", "s"])
        self.assertEqual(rc, 0, err)
        rc, _, err = self.build()
        self.assertEqual(rc, 5)
        self.assertIn("live credential", err)

    def test_redteam_uncalibrated_refused(self):
        H.make_engagement(self.tmp, name="eng-rt", mode="redteam")
        H.verified_finding("eng-rt", self.tmp, fid="F-001-vul-rce")
        rc, _, err = H.run(reportgen.main, ["--engagement", "eng-rt",
                                            "--repo-root", str(self.tmp)])
        self.assertEqual(rc, 5)
        self.assertIn("calibration", err)


class TestGovernedImpactSections(ReportBase):
    """§7.5 — risk / impact / kill-chain sections derived from disk."""

    def _add_risk(self, likelihood="high", impact="critical"):
        return H.run(RISK.main, ["--engagement", self.name, "--repo-root",
                                 str(self.tmp), "--add", "--likelihood",
                                 likelihood, "--impact", impact,
                                 "--finding", "F-001-vul-sqli"])

    def test_open_risk_refuses_report(self):
        self.make_reported_finding()
        rc, _, err = self._add_risk()
        self.assertEqual(rc, 0, err)
        rc, _, err = self.build()
        self.assertEqual(rc, 5)
        self.assertIn("open risk", err)

    def test_risk_section_shows_accepted_residual(self):
        self.make_reported_finding()
        rc, _, err = self._add_risk()
        self.assertEqual(rc, 0, err)
        rc, _, err = H.run(RISK.main, ["--engagement", self.name,
                                       "--repo-root", str(self.tmp),
                                       "--accept", "X-001", "--by",
                                       H.PRINCIPAL, "--reason", "low residual"])
        self.assertEqual(rc, 0, err)
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        doc = (self.eng / "report" / "report-assessment.md").read_text()
        self.assertIn("## Risk and priority", doc)
        self.assertIn("X-001", doc)
        self.assertIn("P1", doc)
        self.assertIn("Residual / accepted risk", doc)

    def test_impact_section_derives_blast(self):
        self.set_roe("sensitivity:\n  default: moderate\n"
                     "blast_radius_ceiling: high\n")
        self.make_reported_finding()
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        doc = (self.eng / "report" / "report-assessment.md").read_text()
        self.assertIn("## Impact governance", doc)
        self.assertIn("Declared sensitivity", doc)
        self.assertIn("Derived blast per authorized decision", doc)
        # the scan decision's derived blast tier appears in the table
        self.assertIn("| scan |", doc)

    def test_killchain_section_no_profile(self):
        self.make_reported_finding()
        rc, _, err = self.build()
        self.assertEqual(rc, 0, err)
        doc = (self.eng / "report" / "report-assessment.md").read_text()
        self.assertIn("## Kill-chain coverage", doc)
        self.assertIn("no killchain profile", doc)

    def test_killchain_section_derived_redteam(self):
        H.make_engagement(self.tmp, name="eng-rtk", mode="redteam")
        eng = self.tmp / "pentest" / "eng-rtk"
        H.verified_finding("eng-rtk", self.tmp, fid="F-001-vul-rce")
        sect = reportgen.killchain_section(eng, "redteam")
        self.assertIn("initial-access", sect)
        self.assertIn("covered", sect)
        self.assertIn("20%", sect)
        self.assertIn("gap", sect)


if __name__ == "__main__":
    unittest.main()
