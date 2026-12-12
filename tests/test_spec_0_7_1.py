# SPDX-License-Identifier: Apache-2.0
"""spec-0.7.1 (CONTRACT-spec-0.7.1.md S1, S2, S4, S7, S8), the spec side, tests first.

(a) every new vector is on disk as tools/gen_vectors_0_7_1.py builds it, and no existing vector file changed;
(b) the reference tools (tools/canon.py, tools/files.py) reproduce every new vector;
(c) the vectors of the new kinds validate against their schemas;
(d) as-of picks follow the 5.5 ok rule, checked here independently of tools/files.py;
(e) every receipt of the files host verifies by section 10 with its key document alone;
(f) invalid files documents fail with E_FILES_DOC; which document a client that knows both uses;
(g) SPEC.md states the rules: each new code in 10.2, 9.10, the 14 entry, S5 moved to spec-0.8.

Choices the contract leaves open, each taken by the test writer's lean (SPEC.md 13, D126 to D133):

S1
* `mesh` is exactly the origin of `name`'s host (`https://<host>`, no path); a loopback origin only for an unrooted
  host. Both members required with E_LISTED_ELSEWHERE and forbidden otherwise; the code is never an error envelope's.
S2
* `listed` is only ever true; with it `mesh`, `publisher` and `last_seen` (a date, 3.2) are required.
* Listed members on function answers and find results only; `listed` in a class answer is refused.
* The must-ignore rule covers members no describe answer or find result defines, in class and function answers and
  find results; object and catalogue answers and nested objects stay exact, so no existing vector changes result.
S7
* One code, E_FILES_DOC, for the files document, the index files and the catalogue.
* Index files and the catalogue ignore unknown members (as 9.6 and 9.7 do).
* A client that knows both documents uses the mesh document; the files document only after a 404 there; a files
  document not retrieved then is E_MESH_DOC.
* Pages of exactly 1,000 entries except the last; `next` on every page but the last.
* The pick: the last entry (by tx, then receipt hash) with tx and asof both at or before the asof.
* The catalogue entry names its function `name` (the contract's list), not `fn` as a find result does; label,
  description and facets optional; kind function or class.
S8
* E_KEY_NOT_HELD's body is checked by its own kind (key-not-held); malformed bodies are E_ENVELOPE; held may be
  empty; key order is code-point order.
S5: not additive (D133): moved to spec-0.8; no text in 10.1 and no vector.
"""

import json
import re
import subprocess
import sys
import unittest

from helpers import ROOT, canon

sys.path.insert(0, str(ROOT / "tools"))
import files  # noqa: E402
import gen_vectors_0_7_1 as G  # noqa: E402  (builds the vectors in memory)
from test_vectors import validator  # noqa: E402

SPEC = (ROOT / "SPEC.md").read_text(encoding="utf-8")
FLAT = re.sub(r"\s+", " ", SPEC)
NEW = {v["id"]: v for v in G.VECTORS}
ALL = {v["id"]: v for v in canon.load_vectors()}
BASE = "spec-0.7.0"  # the release this round starts from
RELEASE = "spec-0.7.1"  # this round's own release


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True).stdout


def has_base():
    return all(subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", t + "^{commit}"],
                              capture_output=True).returncode == 0 for t in (BASE, RELEASE))


class VectorFiles(unittest.TestCase):
    def test_every_new_vector_is_on_disk_unchanged(self):
        self.assertEqual(len(NEW), 161)
        for id_, vec in NEW.items():
            with self.subTest(id_):
                self.assertIn(id_, ALL)
                self.assertEqual({k: x for k, x in ALL[id_].items() if k != "_file"}, vec)
                self.assertTrue(vec["description"].startswith("spec-0.7.1: "))
                self.assertEqual(vec["valid"], not id_.startswith("invalid/"))

    @unittest.skipUnless(has_base(), "the spec-0.7.0 or spec-0.7.1 tag is not in this clone")
    def test_no_existing_vector_changed(self):
        names = [n for n in git("ls-tree", "-r", "--name-only", BASE, "--", "vectors").decode().split("\n")
                 if n.endswith(".json")]
        self.assertGreater(len(names), 2000)
        for n in names:
            self.assertTrue((ROOT / n).exists(), f"{n} was removed or moved")
            self.assertEqual((ROOT / n).read_bytes(), git("show", f"{BASE}:{n}"), n)
        # the vectors this round added: those at its own release tag, not HEAD (later rounds add more)
        released = [n for n in git("ls-tree", "-r", "--name-only", RELEASE, "--", "vectors").decode().split("\n")
                    if n.endswith(".json")]
        self.assertEqual(len(released) - len(names), len(NEW))

    def test_every_vector_named_in_s6_and_s7(self):
        for id_ in ("envelope/not-covered-listed-elsewhere", "describe/find-result-listed", "describe/function-listed",
                    "describe/function-unknown-member", "describe/find-result-unknown-member",
                    "envelope/pending-reused-for-repeat", "key-not-held/body", "files/document",
                    "invalid/files-not-found", "files-bindings/history", "files-versions/page-full-with-next",
                    "files-versions/last-page", "files-members/page", "asof-pick/withdrawn",
                    "asof-pick/before-first-version", "asof-pick/two-pages-latest", "catalog/files-host"):
            self.assertIn(id_, NEW)
        kinds = {v["kind"] for v in NEW.values()}
        self.assertTrue({"files", "files-bindings", "files-versions", "files-members", "catalog", "asof-pick",
                         "key-not-held"} <= kinds)


class ReferenceTools(unittest.TestCase):
    def test_every_new_vector(self):
        for id_, vec in NEW.items():
            with self.subTest(id_):
                self.assertEqual(canon.check_vector(vec), [])

    def test_codes(self):
        self.assertEqual(canon.ERROR_CODES[-3:], ("E_LISTED_ELSEWHERE", "E_FILES_DOC", "E_KEY_NOT_HELD"))


SCHEMA_OF = {"files-bindings": "files-bindings", "files-versions": "files-versions", "files-members": "files-members",
             "catalog": "catalog", "key-not-held": "key-not-held"}


class Schemas(unittest.TestCase):
    def test_valid_vectors_satisfy_their_schema(self):
        for id_, vec in NEW.items():
            if not vec["valid"]:
                continue
            with self.subTest(id_):
                kind = vec["kind"]
                if kind in SCHEMA_OF:
                    validator(SCHEMA_OF[kind]).validate(json.loads(vec["input"]))
                elif kind == "files":
                    validator("files-document").validate(json.loads(vec["env"]["files"]["https"]["body"]))
                elif kind == "asof-pick":
                    for page in vec["pages"]:
                        validator("files-versions").validate(json.loads(page))
                elif kind == "describe":
                    doc = json.loads(vec["input"])
                    validator("describe-" + doc["kind"]).validate(doc)
                elif kind == "find-result":
                    validator("find-result").validate(json.loads(vec["input"]))
                elif kind == "envelope":
                    validator("envelope").validate(json.loads(vec["input"]))

    def test_schemas_refuse_what_they_can_express(self):
        cases = {
            "invalid/files-no-receipt": "files-document", "invalid/files-proto": "files-document",
            "invalid/files-versions-over-1000": "files-versions", "invalid/files-versions-next-short-page":
                "files-versions", "invalid/files-versions-no-receipt": "files-versions",
            "invalid/files-members-next-short-page": "files-members", "invalid/files-members-bad-fn-hash":
                "files-members", "invalid/files-bindings-both-hashes": "files-bindings",
            "invalid/files-bindings-no-hash": "files-bindings", "invalid/catalog-kind": "catalog",
            "invalid/catalog-no-cells": "catalog",
            "invalid/key-not-held-held-65": "key-not-held", "invalid/key-not-held-extra-member": "key-not-held",
            "invalid/key-not-held-held-duplicate": "key-not-held", "invalid/key-not-held-arg-reserved":
                "key-not-held", "invalid/describe-function-listed-false": "describe-function",
            "invalid/describe-function-listed-no-mesh": "describe-function",
            "invalid/describe-function-mesh-without-listed": "describe-function",
            "invalid/describe-class-listed": "describe-class",
            "invalid/describe-find-result-listed-no-mesh": "find-result",
            "invalid/envelope-listed-elsewhere-no-mesh": "envelope",
            "invalid/envelope-listed-elsewhere-mesh-with-name-unbound": "envelope",
            "invalid/envelope-listed-elsewhere-in-error": "envelope",
            "invalid/envelope-key-not-held-in-error": "envelope",
            "invalid/envelope-key-not-held-at-cell": "envelope",
        }
        for id_, schema in cases.items():
            vec = NEW[id_]
            doc = json.loads(vec["env"]["files"]["https"]["body"]) if vec["kind"] == "files" else \
                json.loads(vec["input"])
            with self.subTest(id_):
                self.assertFalse(validator(schema).is_valid(doc))

    def test_existing_describe_vectors_still_satisfy_the_schemas(self):
        for vec in ALL.values():
            if vec["kind"] == "describe" and vec["valid"]:
                doc = json.loads(vec["input"])
                if doc.get("kind") in ("class", "function"):
                    with self.subTest(vec["id"]):
                        validator("describe-" + doc["kind"]).validate(doc)


class AsofPicks(unittest.TestCase):
    """(d) The pick, computed here from the 5.5 ok rule alone: the receipt bound to the request (step 5: its asof at
    or before the requested asof) that is the latest version known as of it (tx at or before it), latest by the
    versions order of 9.8 (tx, then receipt hash). No asof: the latest in the files."""

    def ok_rule(self, vec):
        entries = [e for p in vec["pages"] for e in json.loads(p)["versions"]]
        t = vec.get("asof")
        bound = [e for e in entries if t is None or (e["tx"] <= t and e["asof"] <= t)]
        latest = [e for e in bound if not any((f["tx"], f["receipt"]) > (e["tx"], e["receipt"]) for f in bound)]
        self.assertLessEqual(len(latest), 1)
        return latest[0]["receipt"] if latest else None

    def test_valid_picks(self):
        picks = [v for v in NEW.values() if v["kind"] == "asof-pick" and v["valid"]]
        self.assertGreaterEqual(len(picks), 10)
        for vec in picks:
            with self.subTest(vec["id"]):
                self.assertEqual(self.ok_rule(vec), vec["picked"])
                if vec["picked"] is None:
                    self.assertEqual(vec["outcome"], "not_covered")
                    continue
                text = vec["receipts"][vec["picked"]]
                result = canon.verify_receipt(text.encode(), vec["keys"])
                self.assertEqual((result["hash"], result["level"]), (vec["picked"], "signed"))
                r = json.loads(text)
                self.assertEqual(canon.cell_id(r["cell"]), vec["cell_id"])
                self.assertEqual(vec["outcome"], "not_covered" if "withdrawn" in r else "ok")
                if "asof" in vec:  # step 5 of 5.5: the receipt answers the request
                    self.assertLessEqual(r["asof"], vec["asof"])

    def test_the_cases_the_contract_names(self):
        self.assertIsNone(NEW["asof-pick/before-first-version"]["picked"])
        self.assertEqual(NEW["asof-pick/withdrawn"]["outcome"], "not_covered")
        self.assertIsNotNone(NEW["asof-pick/withdrawn"]["picked"])
        self.assertEqual(len(NEW["asof-pick/two-pages-latest"]["pages"]), 2)
        self.assertEqual(len(json.loads(NEW["asof-pick/two-pages-latest"]["pages"][0])["versions"]), 1000)


class FilesHostReceipts(unittest.TestCase):
    """(e) Every receipt of the files host verifies by section 10 with its key document alone."""

    def test_keys_are_the_files_host_document_alone(self):
        self.assertEqual(set(G.FILES_KEYS), {"files.example.net"})
        for vec in NEW.values():
            if vec["kind"] == "asof-pick":
                self.assertEqual(vec["keys"], G.FILES_KEYS)

    def test_every_receipt_verifies(self):
        receipts = G.USD_VERSIONS + G.JPY_VERSIONS + [G.G1, G.G2]
        self.assertEqual(len(receipts), 5 + 1001 + 2)
        for r in receipts:
            result = canon.verify_receipt(json.dumps(r).encode(), G.FILES_KEYS)
            self.assertEqual(result["level"], "signed")
            self.assertEqual(result["hash"], canon.receipt_hash(r))
        self.assertIn("withdrawn", G.V3)

    def test_receipts_in_vectors_verify(self):
        for vec in NEW.values():
            if vec["kind"] == "asof-pick" and vec["valid"]:
                for h, text in vec["receipts"].items():
                    with self.subTest(vec["id"]):
                        self.assertEqual(canon.verify_receipt(text.encode(), vec["keys"])["hash"], h)


def env_of(doc_status, doc=None, mesh_status=None, mesh=None):
    e = G.files_env(doc, files_status=doc_status)
    if mesh_status is not None:
        e["mesh"] = {"https": {"status": mesh_status}}
        if mesh_status == 200:
            e["mesh"]["https"]["body"] = json.dumps(mesh)
    return e


class FilesDocument(unittest.TestCase):
    """(f)"""

    def test_invalid_files_documents_fail_with_their_code(self):
        bad = [v for v in NEW.values() if v["kind"] == "files" and not v["valid"]]
        self.assertGreaterEqual(len(bad), 20)
        self.assertGreaterEqual(sum(v["error"] == "E_FILES_DOC" for v in bad), 18)
        for vec in bad:
            with self.subTest(vec["id"]):
                with self.assertRaises(canon.DatumeshError) as cm:
                    files.resolve_files(vec["host"], vec["env"])
                self.assertEqual(cm.exception.code, vec["error"])

    def test_index_files_fail_with_e_files_doc(self):
        for vec in NEW.values():
            if vec["kind"] in ("files-bindings", "files-versions", "files-members", "catalog") and not vec["valid"]:
                with self.subTest(vec["id"]):
                    self.assertEqual(vec["error"], "E_FILES_DOC")

    MESH = {"bindings": "https://files.example.net/bindings", "host": "files.example.net", "proto": "datumesh/1",
            "endpoints": {k: f"https://files.example.net/{k}/{{{p}}}" for k, p in
                          (("cell", "cell"), ("descriptor", "hash"), ("jobs", "job"), ("receipt", "hash"))}
            | {"manifest": "https://files.example.net/manifest/{slice_id}/{members_hash}"}}

    def test_a_client_that_knows_both_uses_the_mesh_document(self):
        via, got = files.resolve_host("files.example.net", env_of(200, mesh_status=200, mesh=self.MESH))
        self.assertEqual(via, "mesh")

    def test_files_document_after_a_404_only(self):
        via, got = files.resolve_host("files.example.net", env_of(200, mesh_status=404))
        self.assertEqual((via, got["files"]), ("files", G.FILES_TEMPLATES))
        for status, code in ((503, "E_MESH_DOC"), ("error", "E_MESH_DOC")):
            with self.assertRaises(canon.DatumeshError) as cm:
                files.resolve_host("files.example.net", env_of(200, mesh_status=status))
            self.assertEqual(cm.exception.code, code)

    def test_neither_document_is_e_mesh_doc(self):
        with self.assertRaises(canon.DatumeshError) as cm:
            files.resolve_host("files.example.net", env_of(404, mesh_status=404))
        self.assertEqual(cm.exception.code, "E_MESH_DOC")
        with self.assertRaises(canon.DatumeshError) as cm:
            files.resolve_host("files.example.net", env_of(200, "[]", mesh_status=404))
        self.assertEqual(cm.exception.code, "E_FILES_DOC")

    def test_a_malformed_mesh_document_is_not_passed_over(self):
        with self.assertRaises(canon.DatumeshError) as cm:
            files.resolve_host("files.example.net", env_of(200, mesh_status=200, mesh={"host": "files.example.net"}))
        self.assertEqual(cm.exception.code, "E_MESH_DOC")

    def test_a_spec_0_7_0_client_fails_safe(self):
        self.assertEqual(NEW["invalid/mesh-files-host-only"]["error"], "E_MESH_DOC")


class Envelopes(unittest.TestCase):
    def env(self, body, status=404, request=None):
        r = canon.run_vector({"kind": "envelope", "input": json.dumps(body), "status": status, "keys": {},
                              "request": request or G.LISTED_REQUEST})
        return r.get("error") or r["outcome"]

    def test_listed_elsewhere_only_in_not_covered(self):
        for outcome, status in (("not_covered", 404), ("error", 500), ("bad_request", 400)):
            body = {"error": "E_LISTED_ELSEWHERE", "outcome": outcome}
            if outcome == "not_covered":
                body |= {"mesh": "https://source.example.org", "name": "source.example.org/bank_rate"}
            self.assertEqual(self.env(body, status), "not_covered" if outcome == "not_covered" else "E_ENVELOPE")

    def test_key_not_held_in_no_envelope(self):
        for outcome, status in (("not_covered", 404), ("error", 500), ("bad_request", 400)):
            self.assertEqual(self.env({"error": "E_KEY_NOT_HELD", "outcome": outcome}, status), "E_ENVELOPE")

    def test_verifier_treats_listed_as_name_unbound(self):
        self.assertIn("E_LISTED_ELSEWHERE", canon.REQUEST_CODES)
        self.assertIn("E_NAME_UNBOUND", canon.REQUEST_CODES)


class SpecText(unittest.TestCase):
    def section(self, start, end):
        return FLAT[FLAT.index(start):FLAT.index(end)]

    def test_status_line(self):
        self.assertRegex(SPEC, r"(?m)^Status: draft, revision `spec-0\.7\.[12]`\.")  # spec-0.7.2 bumps the revision

    def test_each_new_code_in_10_2(self):
        table = self.section("### 10.2 Error codes", "### 10.3")
        for code in ("E_LISTED_ELSEWHERE", "E_FILES_DOC", "E_KEY_NOT_HELD"):
            with self.subTest(code):
                self.assertIn(f"| `{code}` |", table)
                self.assertIn("Since `spec-0.7.1`", table[table.index(f"| `{code}` |"):])

    def test_14_has_the_entry_first(self):
        self.assertRegex(SPEC, r"(?m)^### spec-0\.7\.1\s*$")
        changes = SPEC[SPEC.index("## 14. Changes"):]
        self.assertLess(changes.index("### spec-0.7.1"), changes.index("### spec-0.7.0"))
        entry = self.section("### spec-0.7.1", "### spec-0.7.0")
        for word in ("Released 2026-12-05", "E_LISTED_ELSEWHERE", "E_FILES_DOC", "E_KEY_NOT_HELD", "9.10", "spec-0.8",
                     "Additive", "161"):
            self.assertIn(word, entry)

    def test_5_5(self):
        s = self.section("### 5.5 Response envelope", "### 5.6 Slices")
        self.assertIn("present exactly when `error` is `E_LISTED_ELSEWHERE`", s)
        self.assertIn("exactly `https://<host>`", s)
        self.assertIn("does not send the original request again while the job is known", s)
        self.assertIn("a request with a named `asof` that matches a completed job", s)

    def test_5_6_key_not_held(self):
        s = self.section("### 5.6 Slices", "### 5.7 Batches")
        self.assertIn("**The JSON protocol `/slice` is unchanged**", s)
        self.assertIn("at most 64 values", s)

    def test_9_10(self):
        s = self.section("### 9.10 Hosts of plain files", "## 10. Verification")
        for text in ("/.well-known/datumesh-files.json", "`E_FILES_DOC`", "**Verification is unchanged.**",
                     "**Immutability, the publisher's obligation.**", "**What a files host cannot answer**",
                     "**The publisher's catalogue**", "every page but the last holds exactly 1,000 entries",
                     "invalid/mesh-files-host-only", "Only when the mesh document's retrieval answers 404"):
            with self.subTest(text):
                self.assertIn(text, s)

    def test_16_8_rules(self):
        s = self.section("### 16.8 describe and short ids", "### 16.9")
        self.assertIn("**A client MUST ignore a member of a `find` result, a class answer or a function answer "
                      "that it does not know**", s)
        self.assertIn("**A client that knows `listed` MUST present a listed result as held elsewhere", s)

    def test_s5_moved_to_spec_0_8(self):
        d = self.section("| D133 |", "## 14. Changes")
        self.assertIn("it moves to `spec-0.8`", d)
        self.assertNotIn("withdrawals", self.section("### 10.1 Procedure", "### 10.2"))

    def test_decisions(self):
        for n in range(126, 134):
            self.assertRegex(SPEC, rf"(?m)^\| D{n} \|")

    def test_section_11_lists_the_kinds(self):
        s = self.section("## 11. Test vectors", "## 12. Security")
        for kind in ("files", "files-bindings", "files-versions", "files-members", "catalog", "asof-pick",
                     "key-not-held"):
            self.assertIn(f"| `{kind}` (since `spec-0.7.1`) |", s)
        self.assertIn("tools/gen_vectors_0_7_1.py", s)


if __name__ == "__main__":
    unittest.main()
