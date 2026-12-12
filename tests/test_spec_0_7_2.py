"""spec-0.7.2 (the owner's ruling of 5 Dec 2026): section 9.10, hosts of plain files, is marked provisional (D134).

Nothing else changes: no vector, schema or tool changes, and every spec-0.7.1 vector file is byte-identical.
"""
import re
import subprocess
import unittest

from helpers import ROOT

SPEC = (ROOT / "SPEC.md").read_text(encoding="utf-8")
FLAT = re.sub(r"\s+", " ", SPEC)
README = (ROOT / "README.md").read_text(encoding="utf-8")
PROVISIONAL = ("**Provisional** (since `spec-0.7.2`, D134): this layout is a draft until receipts are packed into "
               "pages; a writer and a reader may use it, but it will change, and no client may treat it as final.")


def section(start, end):
    return FLAT[FLAT.index(start):FLAT.index(end)]


class SpecText(unittest.TestCase):
    def test_status_line(self):
        self.assertRegex(SPEC, r"(?m)^Status: draft, revision `spec-0\.7\.[23]`\.")

    def test_readme_revision(self):
        self.assertRegex(README, r"revision `spec-0\.7\.[23]`")

    def test_9_10_opens_with_the_provisional_status_line(self):
        s = section("### 9.10 Hosts of plain files", "## 10. Verification")
        body = s[len("### 9.10 Hosts of plain files "):]
        self.assertTrue(body.startswith(PROVISIONAL), body[:300])

    def test_d134(self):
        self.assertRegex(SPEC, r"(?m)^\| D134 \|")
        d = section("| D134 |", "## 14. Changes")
        for word in ("9.10", "provisional", "`spec-0.7.2`", "790,000", "3.2 GB", "5 Dec"):
            with self.subTest(word):
                self.assertIn(word, d)

    def test_14_has_the_entry_first(self):
        changes = SPEC[SPEC.index("## 14. Changes"):]
        self.assertRegex(changes, r"(?m)^### spec-0\.7\.2\s*$")
        self.assertLess(changes.index("### spec-0.7.2"), changes.index("### spec-0.7.1"))
        entry = section("### spec-0.7.2", "### spec-0.7.1")
        for word in ("Released 2026-12-05", "9.10", "provisional", "D134", "nothing else changes"):
            with self.subTest(word):
                self.assertIn(word, entry)

    def test_nothing_else_changes(self):
        # Between the spec-0.7.1 and spec-0.7.2 releases: only SPEC.md, README.md and tests change.
        out = subprocess.run(["git", "-C", str(ROOT), "diff", "--name-only", "refs/tags/spec-0.7.1", "refs/tags/spec-0.7.2", "--", "."],
                             capture_output=True, text=True)
        if out.returncode != 0:
            self.skipTest("no git history or no tag spec-0.7.1 or spec-0.7.2")
        changed = [p for p in out.stdout.split() if p]
        for p in changed:
            with self.subTest(p):
                self.assertTrue(p in ("SPEC.md", "README.md") or p.startswith("tests/"), p)


if __name__ == "__main__":
    unittest.main()
