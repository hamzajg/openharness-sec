"""test_scenarios.py — SCENARIOS.md checklist suite. Offline."""

import tempfile
import unittest
from unittest import mock
from pathlib import Path

import helpers as H
import _common as C
import scenarios as SC


class ScenarioBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.eng = H.make_engagement(self.tmp)
        self.name = "eng-test"

    def tearDown(self):
        self._tmp.cleanup()


class TestScenarios(ScenarioBase):
    def test_scenarios_file_seeded(self):
        p = self.eng / "SCENARIOS.md"
        self.assertTrue(p.exists())
        self.assertIn("S-01", p.read_text())

    def test_list_and_status(self):
        rc, out, _ = H.run(SC.main,
                           ["--engagement", self.name,
                            "--repo-root", str(self.tmp), "--list"])
        self.assertEqual(rc, 0)
        self.assertIn("S-06", out)
        rc, out, _ = H.run(SC.main,
                           ["--engagement", self.name,
                            "--repo-root", str(self.tmp), "--status"])
        self.assertEqual(rc, 0)
        self.assertIn("0/", out)

    def test_check_flips_and_links_finding(self):
        rc, out, err = H.run(
            SC.main,
            ["--engagement", self.name, "--repo-root", str(self.tmp),
             "--check", "S-06",
             "--finding", "F-001-vuln-sqli", "--note", "verified"])
        self.assertEqual(rc, 0, err)
        text = (self.eng / "SCENARIOS.md").read_text()
        self.assertIn("- [x] S-06", text)
        self.assertIn("F-001-vuln-sqli", text)
        # S-1 must not collide with S-10 etc (exact id match)
        rc, _, err = H.run(
            SC.main,
            ["--engagement", self.name, "--repo-root", str(self.tmp),
             "--check", "S-99"])
        self.assertEqual(rc, 2)

    def test_status_counts_checked(self):
        H.run(SC.main,
              ["--engagement", self.name, "--repo-root", str(self.tmp),
               "--check", "S-01"])
        H.run(SC.main,
              ["--engagement", self.name, "--repo-root", str(self.tmp),
               "--check", "S-02"])
        rc, out, _ = H.run(SC.main,
                           ["--engagement", self.name,
                            "--repo-root", str(self.tmp), "--status"])
        self.assertIn("2/", out)


class TestScenarioAnnotations(ScenarioBase):
    def test_class_phase_standard_parsed(self):
        text = (self.eng / "SCENARIOS.md").read_text()
        items = {i["id"]: i for i in C.parse_scenario_items(text)}
        s6 = items["S-06"]
        self.assertEqual(s6["action_class"], "exploit")
        self.assertEqual(s6["phase"], "exploit")
        self.assertEqual(s6["standard"], "WSTG-ATHN-01")
        self.assertEqual(items["S-04"]["phase"], "recon")
        self.assertTrue(items["S-14"]["standard"].startswith("ATTACK:"))


class TestWorkspaceSeeding(ScenarioBase):
    def test_repo_root_seeds_infra_and_library(self):
        # make_engagement used tmp as repo_root -> pentest/ + techniques/
        self.assertTrue((self.tmp / "pentest" / "INFRA.md").exists())
        man = self.tmp / "techniques" / "LIBRARY.manifest"
        self.assertTrue(man.exists())
        self.assertIn("entries: []", man.read_text())

    def test_engagement_lives_under_pentest(self):
        self.assertTrue((self.tmp / "pentest" / "eng-test").is_dir())
        self.assertFalse((self.tmp / "engagements").exists())


if __name__ == "__main__":
    unittest.main()


class TestBlueprintHints(unittest.TestCase):
    def test_scaffold_appends_advisory_hints(self):
        import shutil
        import blueprint as bp
        import scaffold
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        bp_root = tmp / "blueprints"
        d = bp_root / "B-001-test"
        d.mkdir(parents=True)
        (d / "blueprint.md").write_text(
            "# B-001: test pattern\n\n## Archetype\n"
            "assessment docker compose sqli api engagement\n\n"
            "## Reusable angles\ntry sqli on the login api\n")
        (d / "meta.yaml").write_text(
            "id: B-001\nslug: test\narchetype: test pattern\nmode: assessment\n")
        repo = tmp / "repo"
        repo.mkdir()
        with mock.patch.object(bp, "blueprints_root",
                                       lambda: bp_root):
            rc, out, err = H.run(
                scaffold.main,
                ["--name", "eng-hint", "--mode", "assessment",
                 "--repo-root", str(repo)])
        self.assertEqual(rc, 0, err)
        text = (repo / "pentest" / "eng-hint" / "SCENARIOS.md").read_text()
        self.assertIn("## Blueprint hints (advisory)", text)
        self.assertIn("B-001", text)
        # hints must not be counted as checklist items
        items = [l for l in text.splitlines() if l.startswith("- [")]
        self.assertTrue(all("S-" in l for l in items))
        rc, out, _ = H.run(
            SC.main,
            ["--engagement", "eng-hint", "--repo-root", str(repo),
             "--status"])
        self.assertEqual(rc, 0)
        self.assertIn("0/", out)

    def test_no_hints_without_blueprints(self):
        import shutil
        import blueprint as bp
        import scaffold
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        repo = tmp / "repo"
        repo.mkdir()
        with mock.patch.object(bp, "blueprints_root",
                                       lambda: tmp / "empty-bps"):
            rc, _, err = H.run(
                scaffold.main,
                ["--name", "eng-nohint", "--mode", "assessment",
                 "--repo-root", str(repo)])
        self.assertEqual(rc, 0, err)
        text = (repo / "pentest" / "eng-nohint" / "SCENARIOS.md").read_text()
        self.assertNotIn("Blueprint hints", text)
