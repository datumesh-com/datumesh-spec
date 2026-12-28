# SPDX-License-Identifier: Apache-2.0
"""Every vector passes, the set covers every rule, and the schemas agree."""

import json
import re
import sys
import unittest

import jsonschema
import referencing

from helpers import ROOT, canon

VECTORS = canon.load_vectors()


def schema_registry():
    resources = []
    for path in sorted((ROOT / "schemas").glob("*.json")):
        schema = json.loads(path.read_text())
        resources.append((schema["$id"], referencing.Resource.from_contents(schema)))
    return referencing.Registry().with_resources(resources)


REGISTRY = schema_registry()


def validator(name):
    schema = REGISTRY.contents(f"https://datumesh.com/schemas/1/{name}.schema.json")
    return jsonschema.Draft202012Validator(schema, registry=REGISTRY)


class Vectors(unittest.TestCase):
    def test_valid_vectors_round_trip(self):
        """Test 1: parse -> canonicalise -> bytes and hash equal the vector's."""
        for vec in VECTORS:
            if vec["valid"] and "canonical" in vec:
                with self.subTest(vec["id"]):
                    self.assertEqual(canon.check_vector(vec), [])
                    canonical = vec["canonical"].encode("utf-8")
                    self.assertEqual(canon.sha256_hex(canonical), vec["sha256"])
                    # The canonical bytes are a fixed point.
                    if vec["kind"] != "receipt":
                        self.assertEqual(canon.jcs(canon.parse_json(canonical)), canonical)

    def test_invalid_vectors_fail_with_stated_code(self):
        """Test 2: every invalid vector fails with exactly its error code."""
        for vec in VECTORS:
            if not vec["valid"]:
                with self.subTest(vec["id"]):
                    self.assertEqual(canon.run_vector(vec).get("error"), vec["error"])

    def test_other_valid_vectors(self):
        for vec in VECTORS:
            if vec["valid"] and "canonical" not in vec:
                with self.subTest(vec["id"]):
                    self.assertEqual(canon.check_vector(vec), [])

    def test_uri_identity(self):
        """Test 5: URI -> canonical object -> URI is the identity."""
        uris = [v for v in VECTORS if v["kind"] == "uri" and v["valid"]]
        self.assertGreaterEqual(len(uris), 10)
        for vec in uris:
            with self.subTest(vec["id"]):
                ref = canon.parse_uri(vec["input"], vec["signature"])
                self.assertEqual(ref, vec["object"])
                self.assertEqual(canon.format_uri(ref), vec["input"])
                again = canon.parse_uri(canon.format_uri(vec["object"]), vec["signature"])
                self.assertEqual(again, vec["object"])
                self.assertEqual(vec["https"], "https://mesh.example/cell/" + vec["input"][len("cell://"):])


class Coverage(unittest.TestCase):
    def test_counts(self):
        self.assertGreaterEqual(len(VECTORS), 60)
        self.assertGreaterEqual(sum(not v["valid"] for v in VECTORS), 5)

    def count(self, valid, *needles):
        return sum(v["valid"] == valid and any(n in v["id"] for n in needles) for v in VECTORS)

    def test_spec_0_2_0_counts(self):
        """Step 0.2b brief: at least 10+10 unit, 8+8 blob and 12 envelope vectors."""
        self.assertGreaterEqual(self.count(True, "/unit-", "unit/"), 10)
        self.assertGreaterEqual(self.count(False, "-unit-", "invalid/unit-"), 10)
        self.assertGreaterEqual(self.count(True, "blob"), 8)
        self.assertGreaterEqual(self.count(False, "blob"), 8)
        envelopes = [v for v in VECTORS if v["kind"] == "envelope"]
        self.assertGreaterEqual(len(envelopes), 12)
        valid = [v for v in envelopes if v["valid"]]
        self.assertEqual({v["outcome"] for v in valid}, set(canon.ENVELOPE_MEMBERS))
        self.assertEqual({v["trust"] for v in valid if "trust" in v}, set(canon.TRUST))

    def test_unique_ids_match_files(self):
        ids = [v["id"] for v in VECTORS]
        self.assertEqual(len(ids), len(set(ids)))
        for vec in VECTORS:
            self.assertEqual(vec["_file"], f"vectors/{vec['id']}.json")

    def test_every_error_code_has_a_vector(self):
        # E_EVAL_UNAVAILABLE and E_INPUT_SUPERSEDED are not failures: they appear as the code of
        # valid receipt vectors. Formula codes (SPEC 15.11) are not verification codes; the formula
        # tests cover them.
        used = {v["error"] for v in VECTORS if not v["valid"] and not v["error"].startswith("E_FORMULA_")} | \
            {v["code"] for v in VECTORS if "code" in v}
        # E_JOB_UNKNOWN (spec-0.4.1), E_SLICE_AT_CELL and E_NAME_UNBOUND (spec-0.4.2) are a mesh's
        # answers about a request, never a client's failure: they appear in valid envelope vectors.
        # E_FOREIGN_UNAVAILABLE (spec-0.4.3) is a mesh's or resolver's answer in an error envelope;
        # E_NAMESPACE_SUSPENDED (spec-0.5.0) a write refusal, carried by not_covered for a refused import.
        # E_WHATIF_UNSUPPORTED (spec-0.6.0) is a request code: a bad_request answer at whatif; E_WHATIF_NO_SOLUTION
        # is a fault, carried by a valid not_covered envelope like the formula faults.
        used |= (set(canon.REQUEST_CODES) | {"E_FOREIGN_UNAVAILABLE", "E_NAMESPACE_SUSPENDED",
                                             "E_WHATIF_UNSUPPORTED"}) & {
            json.loads(v["input"]).get("error") for v in VECTORS if v["kind"] == "envelope" and v["valid"]}
        used |= {"E_WHATIF_NO_SOLUTION"} & {
            json.loads(v["input"]).get("fault") for v in VECTORS if v["kind"] == "envelope" and v["valid"]}
        # spec-0.7.1: E_KEY_NOT_HELD is the reference mesh's answer at its convenience routes, in the body of a valid
        # key-not-held vector (5.6), never an envelope's or a client's failure.
        used |= {"E_KEY_NOT_HELD"} & {
            json.loads(v["input"]).get("error") for v in VECTORS if v["kind"] == "key-not-held" and v["valid"]}
        self.assertEqual(set(canon.ERROR_CODES) - used, set())
        self.assertEqual(used - set(canon.ERROR_CODES), set())

    def test_code_only_on_valid_receipts_at_level_signed(self):
        """SPEC 11: a valid receipt vector may carry code E_EVAL_UNAVAILABLE (spec-0.3.0: no value to
        compare) or E_INPUT_SUPERSEDED (spec-0.4.0: a value and a lineage), at level signed."""
        with_code = [v for v in VECTORS if "code" in v]
        self.assertGreaterEqual(len(with_code), 3)
        for vec in with_code:
            with self.subTest(vec["id"]):
                self.assertEqual((vec["kind"], vec["valid"], vec["level"]), ("receipt", True, "signed"))
                self.assertIn(vec["code"], ("E_EVAL_UNAVAILABLE", "E_INPUT_SUPERSEDED"))
                if vec["code"] == "E_EVAL_UNAVAILABLE":
                    self.assertNotIn("value", vec["recompute"])
                else:
                    self.assertIn("lineage", vec["recompute"])
        for vec in VECTORS:
            if vec["kind"] == "receipt" and vec["valid"] and "recompute" in vec and "value" not in vec["recompute"]:
                with self.subTest(vec["id"]):
                    self.assertIn("code", vec)

    def test_spec_0_3_0_counts(self):
        """The time rules of spec-0.3.0: inputs with differing asofs, and ok/stale under the revised binding."""
        receipts = {v["id"]: v for v in VECTORS if v["kind"] == "receipt"}
        self.assertEqual(receipts["receipt/computed-inputs-earlier-asof"]["level"], "recomputed")
        self.assertEqual(receipts["receipt/computed-input-equal-asof"]["level"], "recomputed")
        self.assertEqual(receipts["invalid/receipt-input-later-asof"]["error"], "E_TIME_ORDER")
        envelopes = {v["id"]: v for v in VECTORS if v["kind"] == "envelope"}
        ok, stale = envelopes["envelope/served-ok"], envelopes["envelope/served-stale"]
        self.assertEqual((ok["outcome"], stale["outcome"]), ("ok", "stale"))
        self.assertEqual(ok["request"], stale["request"])
        self.assertEqual(json.loads(ok["input"])["receipt"], json.loads(stale["input"])["receipt"])

    def test_every_type_appears_valid_and_invalid(self):
        for type_ in canon.TYPES:
            scalars = [v for v in VECTORS if v["kind"] == "scalar" and f'"{type_}"' in v.get("input", "")]
            self.assertTrue(any(v["valid"] for v in scalars), type_)
            self.assertTrue(any(not v["valid"] for v in scalars), type_)
            receipts = [v for v in VECTORS if v["kind"] == "receipt" and v["valid"]]
            # .get: a withdrawal has no type (spec-0.7.0), and since spec-0.7.3 a type (year) can sort after them
            self.assertTrue(any(json.loads(v["input"]).get("type") == type_ for v in receipts), type_)

    def test_vectors_match_vector_schema(self):
        check = validator("vector")
        for vec in VECTORS:
            with self.subTest(vec["id"]):
                check.validate({k: v for k, v in vec.items() if k != "_file"})

    def test_generator_is_reproducible(self):
        """vectors/ is exactly what tools/gen_vectors.py writes."""
        import gen_vectors  # runs the generator in memory

        produced = {v["id"]: v for v in gen_vectors.VECTORS}
        # spec-0.6.0: its vectors are written by crosscheck/generate_060.py, which builds on gen_vectors.
        sys.path.insert(0, str(ROOT / "crosscheck"))
        import generate_060

        produced.update({v["id"]: v for v in generate_060.VECTORS})
        import generate_061  # spec-0.6.1: its vectors are written by crosscheck/generate_061.py

        produced.update({v["id"]: v for v in generate_061.VECTORS})
        import gen_vectors_0_6_2  # spec-0.6.2: its vectors are written by tools/gen_vectors_0_6_2.py

        produced.update({v["id"]: v for v in gen_vectors_0_6_2.VECTORS})
        import gen_vectors_classes_round  # the classes round: tools/gen_vectors_classes_round.py (K5 rewrites two ids)

        produced.update({v["id"]: v for v in gen_vectors_classes_round.VECTORS})
        import gen_vectors_round_0_7  # the 0.7 round: tools/gen_vectors_round_0_7.py

        produced.update({v["id"]: v for v in gen_vectors_round_0_7.VECTORS})
        import gen_vectors_0_7_1  # spec-0.7.1: tools/gen_vectors_0_7_1.py

        produced.update({v["id"]: v for v in gen_vectors_0_7_1.VECTORS})
        import gen_vectors_0_7_3  # spec-0.7.3, the units round: tools/gen_vectors_0_7_3.py

        produced.update({v["id"]: v for v in gen_vectors_0_7_3.VECTORS})
        import gen_vectors_class_layer  # the class layer (provisional): tools/gen_vectors_class_layer.py

        produced.update({v["id"]: v for v in gen_vectors_class_layer.VECTORS})
        import gen_vectors_rows_by_value  # the rows whose value is this (15.13): tools/gen_vectors_rows_by_value.py

        produced.update({v["id"]: v for v in gen_vectors_rows_by_value.VECTORS})
        import gen_vectors_stop_word  # the word that stops (15.12, provisional): tools/gen_vectors_stop_word.py

        produced.update({v["id"]: v for v in gen_vectors_stop_word.VECTORS})
        import gen_vectors_checks  # the checks beside a figure (16.10, provisional): tools/gen_vectors_checks.py

        produced.update({v["id"]: v for v in gen_vectors_checks.VECTORS})
        import gen_vectors_whatif_lists  # the what-if that reaches every list (5.9, provisional): tools/gen_vectors_whatif_lists.py

        produced.update({v["id"]: v for v in gen_vectors_whatif_lists.VECTORS})
        on_disk = {v["id"]: {k: x for k, x in v.items() if k != "_file"} for v in VECTORS}
        # spec-0.7.3: decimal/sample-* are written by tools/gen_vectors_x_sample.py from the full decimal set, a release
        # asset outside the repository; tests/test_spec_0_7_2_x.py rebuilds them when the asset is at hand.
        produced.update({i: v for i, v in on_disk.items() if i.startswith("decimal/sample-")})
        self.assertEqual(produced, on_disk)


class SpecConsistency(unittest.TestCase):
    SPEC = (ROOT / "SPEC.md").read_text(encoding="utf-8")

    def test_unit_schema_lists_units_md(self):
        defs = json.loads((ROOT / "schemas" / "defs.schema.json").read_text())["$defs"]
        self.assertEqual(set(defs["unitLiteral"]["anyOf"][0]["enum"]), set().union(*canon.UNITS.values()))
        self.assertEqual(set(defs["currency"]["enum"]), canon.CURRENCIES)

    def test_error_table_matches_tool(self):
        table = re.findall(r"^\| `(E_[A-Z_]+)` \|", self.SPEC, re.M)
        self.assertEqual(tuple(c for c in table if not c.startswith("E_FORMULA_")), canon.ERROR_CODES)

    def test_limits_table_matches_tool(self):
        for name, value in canon.LIMITS.items():
            self.assertRegex(self.SPEC, rf"\| `{name}` \| {value} \|")


# Error codes whose rule a JSON Schema can express. Vectors failing with these
# must also fail the schema; the others (NFC, calendars, signatures...) are
# beyond JSON Schema and are the verification procedure's job.
SCHEMA_EXPRESSIBLE = {
    "E_SCHEMA", "E_CANON_NAME", "E_CANON_ARG_NAME", "E_CANON_TYPE", "E_CANON_NUMBER",
    "E_CANON_HEX", "E_CANON_LICENCE", "E_CANON_INSTANT", "E_KEY_DOC",
}
SCHEMA_FOR_KIND = {"scalar": "scalar", "cell": "cell", "ref": "cell-ref", "function": "function", "receipt": "receipt",
                   "envelope": "envelope"}


def slice_schema(doc):
    return "manifest" if isinstance(doc, dict) and "members" in doc else "slice"


class Schemas(unittest.TestCase):
    def test_schemas_have_no_raw_control_characters(self):
        """JavaScript library entries 31 and 45: control characters in patterns are written as
        \\u escapes, never raw (U+0000-U+001F other than LF, and U+007F-U+009F)."""
        for path in (ROOT / "schemas").glob("*.json"):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                bad = sorted({hex(ord(c)) for c in text if (ord(c) < 0x20 and c != "\n") or 0x7F <= ord(c) <= 0x9F})
                self.assertEqual(bad, [])

    def test_schemas_are_valid_2020_12(self):
        for path in (ROOT / "schemas").glob("*.json"):
            with self.subTest(path.name):
                jsonschema.Draft202012Validator.check_schema(json.loads(path.read_text()))

    def test_valid_vectors_satisfy_schema(self):
        for vec in VECTORS:
            if vec["valid"] and vec["kind"] in SCHEMA_FOR_KIND:
                with self.subTest(vec["id"]):
                    validator(SCHEMA_FOR_KIND[vec["kind"]]).validate(canon.parse_json(vec["input"]))
            if vec["valid"] and vec["kind"] == "keys":
                body = vec["env"]["https"].get("body")
                if body:
                    validator("keydoc").validate(json.loads(body))
            if vec["valid"] and vec["kind"] == "uri":
                validator("cell-ref").validate(vec["object"])
            if vec["valid"] and vec["kind"] == "slice":
                doc = canon.parse_json(vec["input"])
                validator(slice_schema(doc)).validate(doc)

    def test_schema_rejects_expressible_invalid_vectors(self):
        checked = 0
        for vec in VECTORS:
            if vec["valid"] or vec["kind"] not in SCHEMA_FOR_KIND or vec["error"] not in SCHEMA_EXPRESSIBLE:
                continue
            if "blob_hex" in vec:  # E_SCHEMA from step 7.7 is about the content, not the receipt's shape
                continue
            if vec["id"] == "invalid/receipt-slice-manifest-schema":  # the manifest's shape, not the receipt's
                continue
            if vec["id"] == "invalid/receipt-source-name-is-publisher":  # spec-0.6.0: compares two members
                continue
            try:
                doc = canon.parse_json(canon.vector_input(vec))
            except canon.DatumeshError:
                continue
            with self.subTest(vec["id"]):
                self.assertFalse(validator(SCHEMA_FOR_KIND[vec["kind"]]).is_valid(doc))
                checked += 1
        self.assertGreater(checked, 30)


if __name__ == "__main__":
    unittest.main()
