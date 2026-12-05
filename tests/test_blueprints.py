"""Blueprint store tests: distill -> seal -> suggest -> verify."""
import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers as H  # noqa: E402
import blueprint as bp  # noqa: E402


def distill(repo, name="eng-test", **kw):
    argv = ["--distill", "--engagement", name, "--repo-root", str(repo)]
    for k, v in kw.items():
        argv += [f"--{k.replace('_', '-')}", str(v)]
    return H.run(bp.main, argv)


def seal(bid):
    return H.run(bp.main, ["--seal", bid])


def fill_draft(path: Path, overrides=None):
    """Replace every <!-- TODO ... --> comment with generic narrative."""
    overrides = overrides or {}
    out, cur = [], None
    skip = 0
    for line in path.read_text().splitlines():
        m = re.match(r"^## (.+)$", line)
        if m:
            cur = m.group(1).strip()
        if "<!--" in line and "TODO" in line:
            out.append(f"- {overrides.get(cur, 'Generic note.')}")
            if "-->" not in line:
                skip = 1
            continue
        if skip:
            if "-->" in line:
                skip = 0
            continue
        out.append(line)
    path.write_text("\n".join(out) + "\n")


def draft_dir():
    return next(bp.blueprints_root().glob("B-*"))


class BlueprintTests(unittest.TestCase):
    def setUp(self):
        self.tmp = H.ROOT / "tests" / ".bp-tmp"
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)
        self.tmp.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self._orig = bp.blueprints_root
        bp.blueprints_root = lambda: self.tmp / "blueprints"
        self.addCleanup(setattr, bp, "blueprints_root", self._orig)

    def _engagement(self):
        repo = self.tmp / "targetrepo"
        repo.mkdir(exist_ok=True)
        eng = H.make_engagement(repo, name="eng-test")
        # SCENARIOS.md checklist + findings + decisions
        (eng / "SCENARIOS.md").write_text(
            "# SCENARIOS\n- [x] S-01 recon\n- [ ] S-02 exploit\n")
        for fid, state in [("F-001-vuln-x", "verified"),
                           ("F-002-vuln-y", "draft")]:
            d = eng / "findings" / fid
            d.mkdir(parents=True)
            (d / "state").write_text(state + "\n")
            (d / "finding.md").write_text(
                f"# {fid} [high] Example issue\n\n## Summary\n"
                "T1190-style flaw.\n")
        with (eng / ".auth" / "decisions.log").open("a") as f:
            f.write(json.dumps({
                "action": "authorize", "result": "allowed",
                "action_class": "passive", "egress": "direct"}) + "\n")
            f.write(json.dumps({
                "action": "authorize", "result": "allowed",
                "action_class": "exploit", "egress": "tor"}) + "\n")
        return repo, eng

    def test_distill_drafts_and_pre_fills(self):
        repo, _ = self._engagement()
        rc, out, err = distill(repo)
        self.assertEqual(rc, 0, err)
        d = draft_dir()
        self.assertTrue(d.name.startswith("B-001-"))
        text = (d / "blueprint.md").read_text()
        for sec in ["## Archetype", "## Surface", "## Approach",
                    "## What worked", "## Dead ends",
                    "## Detection notes", "## Reusable angles",
                    "## Provenance"]:
            self.assertIn(sec, text)
        self.assertIn("passive×1", text)
        self.assertIn("exploit×1", text)
        self.assertIn("1/2", text)          # scenarios done/total
        self.assertIn("F-001-vuln-x", text)  # verified finding listed
        self.assertNotIn("F-002-vuln-y", text)  # draft excluded
        self.assertIn("source_repo_hash", text)

    def test_seal_refuses_todo(self):
        repo, _ = self._engagement()
        distill(repo)
        rc, _, err = seal("B-001")
        self.assertEqual(rc, 5)
        self.assertIn("TODO", err)

    def test_seal_refuses_ip_literal(self):
        repo, _ = self._engagement()
        distill(repo)
        d = draft_dir()
        fill_draft(d / "blueprint.md")
        with (d / "blueprint.md").open("a") as f:
            f.write("\nReached http://10.9.8.7:8080 console.\n")
        rc, _, err = seal("B-001")
        self.assertEqual(rc, 5)
        self.assertIn("ip-literal", err)

    def test_seal_refuses_scope_host_token(self):
        repo, _ = self._engagement()
        distill(repo)
        d = draft_dir()
        fill_draft(d / "blueprint.md", {
            "Reusable angles": "Always fuzz app.test first.",
        })
        rc, _, err = seal("B-001")
        self.assertEqual(rc, 5)
        self.assertIn("token:", err)

    def test_seal_refuses_secret_residual(self):
        repo, _ = self._engagement()
        distill(repo)
        d = draft_dir()
        fill_draft(d / "blueprint.md")
        jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c")
        with (d / "blueprint.md").open("a") as f:
            f.write(f"\nLeaked token {jwt}.\n")
        rc, _, err = seal("B-001")
        self.assertEqual(rc, 5)
        self.assertIn("secret:", err)

    def test_seal_success_chain_and_provenance_clean(self):
        repo, _ = self._engagement()
        distill(repo)
        d = draft_dir()
        fill_draft(d / "blueprint.md")
        rc, out, err = seal("B-001")
        self.assertEqual(rc, 0, err)
        man = (bp.blueprints_root() / "BLUEPRINTS.manifest").read_text()
        self.assertIn("B-001", man)
        meta = (d / "meta.yaml").read_text()
        self.assertIn("source_repo_hash", meta)
        self.assertNotIn("targetrepo", meta)
        rc, out, _ = H.run(bp.main, ["--verify"])
        self.assertEqual(rc, 0)
        self.assertIn("OK", out)

    def test_no_engagement_label_in_output(self):
        """Provenance/meta must not carry the engagement name."""
        repo, _ = self._engagement()
        distill(repo)
        d = draft_dir()
        text = (d / "blueprint.md").read_text()
        self.assertNotIn("eng-test", text)
        meta = (d / "meta.yaml").read_text()
        self.assertNotIn("source_engagement", meta)

    def test_suggest_advisory_ranking(self):
        repo, _ = self._engagement()
        distill(repo)
        d = draft_dir()
        fill_draft(d / "blueprint.md", {
            "Reusable angles": "angular SPA api fuzzing recon",
        })
        seal("B-001")
        rc, out, _ = H.run(bp.main, ["--suggest", "spa api fuzzing"])
        self.assertEqual(rc, 0)
        self.assertIn("B-001", out)
        rc, out, _ = H.run(bp.main, ["--suggest", "zzz-nomatch"])
        self.assertEqual(rc, 0)
        self.assertNotIn("B-001", out)

    def test_verify_detects_tamper(self):
        repo, _ = self._engagement()
        distill(repo)
        d = draft_dir()
        fill_draft(d / "blueprint.md")
        seal("B-001")
        meta = d / "meta.yaml"
        meta.write_text(meta.read_text() + "\nforged: true\n")
        rc, _, _ = H.run(bp.main, ["--verify"])
        self.assertNotEqual(rc, 0)

    def test_distill_missing_engagement(self):
        repo = self.tmp / "emptyrepo"
        repo.mkdir()
        rc, _, err = distill(repo, name="nope")
        self.assertEqual(rc, 2)

    def test_chain_with_slugged_dirs_and_draft(self):
        """Slugged B-NNN-slug dirs must chain: prev links + drafts ok."""
        repo, _ = self._engagement()
        distill(repo, slug="first-pass")
        d1 = draft_dir()
        fill_draft(d1 / "blueprint.md")
        seal("B-001")
        # second distill gets B-002; leave it as an unsealed draft
        distill(repo, slug="second-pass")
        dirs = sorted(bp.blueprints_root().glob("B-*"))
        self.assertEqual(len(dirs), 2)
        d2 = dirs[1]
        fill_draft(d2 / "blueprint.md")
        rc, _, err = seal("B-002")
        self.assertEqual(rc, 0, err)
        # third draft left unsealed must not break verify or head
        distill(repo, slug="third-draft")
        rc, out, _ = H.run(bp.main, ["--verify"])
        self.assertEqual(rc, 0, out)
        self.assertIn("OK", out)
        m1 = (d1 / "meta.yaml").read_text()
        m2 = (d2 / "meta.yaml").read_text()
        self1 = re.search(r"^self: (\S+)", m1, re.M).group(1)
        self.assertIn(f"prev: {self1}", m2)

    def test_list_empty_store(self):
        rc, out, _ = H.run(bp.main, ["--list"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "")


if __name__ == "__main__":
    unittest.main()
