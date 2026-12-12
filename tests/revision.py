"""The protocol revision, read from one place: the status line of SPEC.md.

Tests that pin "the revision is at least my own release" use revision() instead of a regex that every later
release has to widen. README.md must name the same revision as SPEC.md.
"""
import re
import unittest

from helpers import ROOT

_STATUS = re.compile(r"(?m)^Status: draft, revision `spec-(\d+)\.(\d+)\.(\d+)`")
_README = re.compile(r"revision `spec-(\d+)\.(\d+)\.(\d+)`")


def _find(pattern, text, where):
    m = pattern.search(text)
    if m is None:
        raise AssertionError(f"{where} does not name a revision (expected {pattern.pattern})")
    return tuple(int(g) for g in m.groups())


def spec_revision():
    return _find(_STATUS, (ROOT / "SPEC.md").read_text(encoding="utf-8"), "SPEC.md status line")


def readme_revision():
    return _find(_README, (ROOT / "README.md").read_text(encoding="utf-8"), "README.md")


def revision():
    """(X, Y, Z) of the revision SPEC.md and README.md both name; fails if either is missing or they differ."""
    s, r = spec_revision(), readme_revision()
    if s != r:
        raise AssertionError(f"SPEC.md names spec-{'.'.join(map(str, s))} but README.md names spec-{'.'.join(map(str, r))}")
    return s


class RevisionAgrees(unittest.TestCase):
    def test_spec_and_readme_name_the_same_revision(self):
        self.assertEqual(spec_revision(), readme_revision())
        self.assertEqual(revision(), spec_revision())
