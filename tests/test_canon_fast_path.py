# SPDX-License-Identifier: Apache-2.0
"""Speed-ups to canonical JSON and receipt hashing: the output stays byte for byte what it was (the user's ruling of
4 Dec: tools/formula.py is the independent party of an audit, so a faster path is allowed only when it changes no
byte and no semantics).

Written by the test writer before the implementation (CONTRACT-spec-0.7.2-x.md, "Speed-ups"). What they pin:

(a) `canon.jcs_reference(value) -> bytes` is today's RFC 8785 encoder, kept as written (`_jcs`, `_jcs_string`,
    `_jcs_number`, `_utf16_key`), and `canon.jcs(value)` gives exactly its bytes, or raises exactly its exception
    (the same type, and for a DatumeshError the same code), on:
    - every JSON file under vectors/, read with `json.loads` (integers stay ints) and with `canon.parse_json`
      (numbers as doubles), and every vector's `input` that parses;
    - edge cases: member names outside ASCII and outside the BMP (UTF-16 order is not code-point order), names that
      differ only past the BMP, every control character, U+007F, U+2028/U+2029, lone surrogates (the E_PARSE_JSON
      fault, in a name or a value, at any depth), numbers of every form `_jcs_number` handles, empty and nested
      containers, booleans and null, values that are not JSON (the same exception type);
    - a seeded random sample of JSON values.
    Literal expected bytes for the edge cases pin the reference itself (tests/test_jcs.py pins RFC 8785's examples).
(b) Receipt hashes: `canon.receipt_hash(r)` is sha256 of `jcs_reference(r without "sig")` for every receipt in the
    vectors, `formula.Answer(r).hash` is the same, and no cache returns a stale hash: a receipt changed in place, a
    receipt added again as a correction, and two receipts of the same cell and times that differ in value each give
    their own hash.
(c) Every vector still regenerates byte for byte and every expected result (receipt hashes, slice entries, cell ids)
    still checks: that is tests/test_vectors.py (`test_generator_is_reproducible`, `test_valid_vectors_round_trip`,
    `test_other_valid_vectors`), tests/test_spec_0_7_2_x.py (`test_asset_counts_and_sample_rebuild`, with the full
    set) and `python tools/canon.py check`; they are cited, not repeated here.
(d) A timing comparison, skipped unless DATUMESH_BENCH=1: it prints and never fails.
"""

import copy
import hashlib
import json
import os
import random
import time
import unittest

from helpers import ROOT, canon  # noqa: F401  (puts tools/ on sys.path)
import formula  # noqa: E402

VECTOR_FILES = sorted((ROOT / "vectors").rglob("*.json"))


def reference():
    ref = getattr(canon, "jcs_reference", None)
    if ref is None:
        raise AssertionError("canon.jcs_reference is missing: today's encoder, kept under that name (the contract)")
    return ref


def outcome(f, value):
    """("ok", bytes) or ("raise", exception type name, code or None)."""
    try:
        return ("ok", f(value))
    except Exception as e:  # noqa: BLE001  (the exception itself is what is compared)
        return ("raise", type(e).__name__, getattr(e, "code", None))


class SameBytes(unittest.TestCase):
    def assertSame(self, value, label=None):
        self.assertEqual(outcome(canon.jcs, value), outcome(reference(), value), label)


# ---------------------------------------------------------------------------------------------------------- (a)
class ReferenceKept(unittest.TestCase):
    def test_reference_is_reachable_and_unchanged_in_kind(self):
        ref = reference()
        self.assertTrue(callable(ref))
        for name in ("_jcs", "_jcs_string", "_jcs_number", "_utf16_key"):
            self.assertTrue(callable(getattr(canon, name, None)), name)
        self.assertIsInstance(ref({"a": [1, "b", None]}), bytes)


class EveryVectorFile(SameBytes):
    def test_files_as_json_loads_reads_them(self):
        ref = reference()
        for path in VECTOR_FILES:
            value = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(str(path.relative_to(ROOT))):
                self.assertEqual(outcome(canon.jcs, value), outcome(ref, value))

    def test_files_as_parse_json_reads_them(self):
        ref = reference()
        for path in VECTOR_FILES:
            value = canon.parse_json(path.read_bytes())
            with self.subTest(str(path.relative_to(ROOT))):
                self.assertEqual(outcome(canon.jcs, value), outcome(ref, value))

    def test_every_input_that_parses(self):
        ref = reference()
        n = 0
        for path in VECTOR_FILES:
            vec = json.loads(path.read_text(encoding="utf-8"))
            text = vec.get("input") if isinstance(vec, dict) else None
            if not isinstance(text, str):
                continue
            try:
                value = canon.parse_json(text.encode("utf-8", "surrogatepass"))
            except canon.DatumeshError:
                continue
            n += 1
            with self.subTest(vec.get("id")):
                self.assertEqual(outcome(canon.jcs, value), outcome(ref, value))
        self.assertGreater(n, 500)


class Strings(SameBytes):
    def test_names_outside_ascii_and_the_bmp(self):
        cases = [
            # RFC 8785 3.2.3: U+1F600 (D83D DE00 in UTF-16) sorts before U+FB33, after it by code point
            ({"\ufb33": 1, "\U0001f600": 2, "\u20ac": 3, "\r": 4, "1": 5, "\u0080": 6, "\u00f6": 7},
             '{"\\r":4,"1":5,"\u0080":6,"\u00f6":7,"\u20ac":3,"\U0001f600":2,"\ufb33":1}'),
            ({"\uffff": "a", "\U00010000": "b"}, '{"\U00010000":"b","\uffff":"a"}'),
            ({"\U0001f601": 0, "\U0001f600": 0}, '{"\U0001f600":0,"\U0001f601":0}'),  # differ only past the BMP
            ({"a\U0001f601": 0, "a\U0001f600": 0, "a": 0}, '{"a":0,"a\U0001f600":0,"a\U0001f601":0}'),
            ({"\U0010ffff": 0, "\U00010000": 0, "\ue000": 0}, '{"\U00010000":0,"\U0010ffff":0,"\ue000":0}'),
            ({"b": "\u00e9\U0001f600", "a": "x"}, '{"a":"x","b":"\u00e9\U0001f600"}'),  # ASCII names, other values
            ({"\u00e9": {"z": 1, "a": 2}}, '{"\u00e9":{"a":2,"z":1}}'),
        ]
        for value, text in cases:
            with self.subTest(text):
                self.assertEqual(reference()(value), text.encode("utf-8"))
                self.assertSame(value)

    def test_every_control_character_and_its_neighbours(self):
        short = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}
        for c in list(range(0x20)) + [0x20, 0x22, 0x2F, 0x5C, 0x7F, 0x80, 0x9F, 0xA0, 0x2028, 0x2029, 0xFEFF]:
            ch = chr(c)
            if c < 0x20:
                esc = short.get(c, "\\u%04x" % c)
            else:
                esc = {0x22: '\\"', 0x5C: "\\\\"}.get(c, ch)
            for value, text in ((ch, f'"{esc}"'), ({ch: ch}, f'{{"{esc}":"{esc}"}}'),
                                ({"k": "a" + ch + "b"}, f'{{"k":"a{esc}b"}}'), ([ch, ch], f'["{esc}","{esc}"]')):
                with self.subTest(c=hex(c), shape=type(value).__name__):
                    self.assertEqual(reference()(value), text.encode("utf-8"))
                    self.assertSame(value)

    def test_lone_surrogates_are_the_parse_fault(self):
        values = ["\ud800", "\udfff", "a\udc00b", "\ud83d", ["x", "\ud800"], {"k": "\udfff"},
                  {"a": {"b": [{"c": "\udc00"}]}}, "\ud83d\ude00\ud800", ["\ude00\ud83d"]]
        for value in values:
            with self.subTest(repr(value)):
                for f in (canon.jcs, reference()):
                    with self.assertRaises(canon.DatumeshError) as cm:
                        f(value)
                    self.assertEqual(cm.exception.code, "E_PARSE_JSON")
                self.assertSame(value)

    def test_lone_surrogates_in_names_raise_as_the_reference_does(self):
        # the reference sorts names by UTF-16 before it writes them, so a lone surrogate in a name raises there
        for value in ({"\ud800": "v"}, {"\udc00": 1, "a": 2}, {"a": {"\udfff": None}}):
            with self.subTest(repr(value)):
                self.assertEqual(outcome(canon.jcs, value)[0], "raise")
                self.assertSame(value)

    def test_a_valid_pair_is_not_a_surrogate(self):
        self.assertEqual(canon.jcs("\U0001f600"), "\"\U0001f600\"".encode("utf-8"))
        self.assertEqual(canon.jcs({"k": "\U0001f600"}), "{\"k\":\"\U0001f600\"}".encode("utf-8"))

    def test_long_strings(self):
        for value in ("a" * 100000, "\u00e9" * 50000, "\x01" * 1000, {"k" * 1000: "v" * 1000}):
            with self.subTest(len(json.dumps(value))):
                self.assertSame(value)


class Numbers(SameBytes):
    CASES = [
        (0, "0"), (-0.0, "0"), (0.0, "0"), (1, "1"), (-1, "-1"), (1.0, "1"), (100.0, "100"), (-100.5, "-100.5"),
        (0.1, "0.1"), (2 ** 53, "9007199254740992"), (2 ** 53 + 1, "9007199254740992"),
        (2 ** 64, "18446744073709552000"), (10 ** 21, "1e+21"), (10 ** 21 - 1, "1e+21"),
        (10 ** 20, "100000000000000000000"),
        (1e21, "1e+21"), (1e22, "1e+22"), (1.5e300, "1.5e+300"), (1e-6, "0.000001"), (1e-7, "1e-7"),
        (1.25e-7, "1.25e-7"), (5e-324, "5e-324"), (1.7976931348623157e308, "1.7976931348623157e+308"),
        (333333333.33333329, "333333333.3333333"), (-0.0000033333333333333333, "-0.0000033333333333333333"),
        (123456789012345680000.0, "123456789012345680000"),
    ]

    def test_every_form(self):
        for value, text in self.CASES:
            with self.subTest(value):
                self.assertEqual(reference()(value), text.encode())
                self.assertSame(value)
                self.assertSame([value])
                self.assertSame({"n": value})
                self.assertSame({"a": [{"b": value}], "c": "x"})  # a number deep inside ASCII names and strings

    def test_not_finite_and_too_large(self):
        for value in (float("nan"), float("inf"), float("-inf"), 10 ** 400, -(10 ** 400), {"a": float("nan")},
                      ["x", 10 ** 400]):
            with self.subTest(repr(value)[:20]):
                got = outcome(canon.jcs, value)
                self.assertEqual(got[0], "raise")
                self.assertSame(value)
        with self.assertRaises(canon.DatumeshError) as cm:
            canon.jcs(float("nan"))
        self.assertEqual(cm.exception.code, "E_PARSE_JSON")

    def test_booleans_are_not_numbers(self):
        for value, text in ((True, "true"), (False, "false"), (None, "null"), ([True, 1, False, 0], "[true,1,false,0]"),
                            ({"t": True, "f": False, "n": None}, '{"f":false,"n":null,"t":true}')):
            with self.subTest(text):
                self.assertEqual(reference()(value), text.encode())
                self.assertSame(value)


class Containers(SameBytes):
    def test_empty_and_nested(self):
        deep = []
        for _ in range(200):
            deep = [deep, {}]
        nested = {}
        for i in range(200):
            nested = {"k%03d" % i: nested, "a": []}
        for value, text in (([], "[]"), ({}, "{}"), ([[]], "[[]]"), ([{}], "[{}]"), ({"a": {}}, '{"a":{}}'),
                            ({"a": []}, '{"a":[]}'), ([[], {}, [[]], {"b": {"c": []}}], '[[],{},[[]],{"b":{"c":[]}}]'),
                            ({"": ""}, '{"":""}'), ([""], '[""]'), ("", '""')):
            with self.subTest(text):
                self.assertEqual(reference()(value), text.encode())
                self.assertSame(value)
        self.assertSame(deep)
        self.assertSame(nested)

    def test_not_json_values_raise_the_same(self):
        class S(str):
            pass

        for value in ((1, 2), {"a": (1,)}, {1, 2}, b"x", {"a": b"x"}, {1: "a"}, {None: "a"}, {("a",): 1},
                      __import__("decimal").Decimal("1.5"), object(), {"a": object()}, [S("x")], {S("k"): S("v")}):
            with self.subTest(repr(value)[:30]):
                self.assertSame(value)


class Random(SameBytes):
    ALPHABET = ["a", "Z", "0", " ", "\"", "\\", "/", "\x00", "\x1f", "\x7f", "\u00e9", "\u2028", "\u20ac", "\ufb33",
                "\uffff", "\U0001f600", "\U00010000", "\U0010ffff", "\t", "\n"]

    def value(self, r, depth):
        k = r.randrange(9 if depth < 4 else 6)
        if k == 0:
            return None
        if k == 1:
            return r.random() < 0.5
        if k == 2:
            return r.choice([r.randrange(-10 ** 6, 10 ** 6), r.uniform(-1e30, 1e30),
                             r.random() * 10 ** r.randrange(-30, 30), 2 ** r.randrange(80), -0.0])
        if k in (3, 4, 5):
            pool = self.ALPHABET[:6] if r.random() < 0.5 else self.ALPHABET
            s = "".join(r.choice(pool) for _ in range(r.randrange(8)))
            return s + ("\ud800" if r.random() < 0.01 else "")
        if k in (6, 7):
            return [self.value(r, depth + 1) for _ in range(r.randrange(5))]
        names = []
        for _ in range(r.randrange(5)):
            pool = self.ALPHABET[:3] if r.random() < 0.6 else self.ALPHABET
            names.append("".join(r.choice(pool) for _ in range(r.randrange(1, 5))))
        return {n: self.value(r, depth + 1) for n in names}

    def test_seeded_values(self):
        r = random.Random("canon-fast-path")
        for i in range(5000):
            v = self.value(r, 0)
            with self.subTest(i=i):
                self.assertSame(v)


# ---------------------------------------------------------------------------------------------------------- (b)
def every_receipt():
    """(where, receipt) for every receipt in the vectors: receipt inputs and the receipts of worlds."""
    for path in VECTOR_FILES:
        vec = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(vec, dict):
            continue
        where = str(path.relative_to(ROOT))
        if vec.get("kind") == "receipt" and vec.get("valid") and isinstance(vec.get("input"), str):
            yield where, json.loads(vec["input"])
        world = vec.get("world")
        if isinstance(world, dict):
            for i, r in enumerate(world.get("receipts", [])):
                yield f"{where} receipts[{i}]", r


def hash_by_reference(r):
    return hashlib.sha256(reference()({k: v for k, v in r.items() if k != "sig"})).hexdigest()


class ReceiptHashes(unittest.TestCase):
    def test_every_receipt_in_the_vectors(self):
        n = 0
        for where, r in every_receipt():
            n += 1
            with self.subTest(where):
                h = hash_by_reference(r)
                self.assertEqual(canon.receipt_hash(r), h)
                self.assertEqual(canon.receipt_hash(r), h)  # asked twice: the same
                self.assertEqual(formula.Answer(r).hash, h)
        self.assertGreater(n, 100)

    def test_a_receipt_changed_in_place(self):
        _, r = next((w, r) for w, r in every_receipt() if r.get("type") == "number" and "cell" in r)
        r = copy.deepcopy(r)
        before = canon.receipt_hash(r)
        self.assertEqual(formula.Answer(r).hash, before)
        r["value"] = "123.456" if r["value"] != "123.456" else "7"
        self.assertNotEqual(canon.receipt_hash(r), before)
        self.assertEqual(canon.receipt_hash(r), hash_by_reference(r))
        self.assertEqual(formula.Answer(r).hash, hash_by_reference(r))
        r["cell"]["args"] = dict(r["cell"]["args"], dm_never="x")  # a nested member changed in place
        self.assertEqual(canon.receipt_hash(r), hash_by_reference(r))
        self.assertEqual(formula.Answer(r).hash, hash_by_reference(r))

    def worlds(self):
        for path in sorted((ROOT / "vectors" / "formula-eval").glob("*.json")):
            vec = json.loads(path.read_text(encoding="utf-8"))
            if vec.get("world", {}).get("receipts"):
                yield path.name, vec

    def test_stored_answers_of_every_world(self):
        """Each stored receipt, read back from a World, carries the reference hash of its own content."""
        n = 0
        for name, vec in self.worlds():
            world = formula.world_of(vec["world"])
            for r in vec["world"]["receipts"]:
                cid = canon.sha256_hex(canon.jcs(r["cell"]))
                versions = [x for x in vec["world"]["receipts"] if x["cell"] == r["cell"]]
                latest = max(versions, key=lambda x: (x["tx"], x["asof"]))
                at = max(latest["tx"], latest["asof"])
                a = world.stored_answer(r["cell"]["fn_hash"], cid, at)
                n += 1
                with self.subTest(name):
                    self.assertIsNotNone(a)
                    self.assertEqual(a.hash, hash_by_reference(a.receipt))
        self.assertGreater(n, 50)

    def lone(self):
        """(vector, index) of a stored receipt with a string value, the only version of its cell in its world."""
        for name, vec in self.worlds():
            rs = vec["world"]["receipts"]
            for i, r in enumerate(rs):
                if isinstance(r.get("value"), str) and sum(1 for x in rs if x["cell"] == r["cell"]) == 1:
                    return vec, i
        raise AssertionError("no world with a lone stored receipt")

    def test_a_correction_added_later_has_its_own_hash(self):
        vec, i = self.lone()
        spec = copy.deepcopy(vec["world"])
        world = formula.world_of(spec)
        r = spec["receipts"][i]
        cid = canon.sha256_hex(canon.jcs(r["cell"]))
        far = "9999-12-31T23:59:59.999999Z"
        first = world.stored_answer(r["cell"]["fn_hash"], cid, far)
        corrected = copy.deepcopy(first.receipt)
        corrected["tx"] = "9999-12-31T00:00:00.000000Z"
        world.add_receipt(corrected)
        second = world.stored_answer(r["cell"]["fn_hash"], cid, far)
        self.assertIs(second.receipt, corrected)
        self.assertEqual(second.hash, hash_by_reference(corrected))
        self.assertNotEqual(second.hash, first.hash)

    def test_same_cell_and_times_different_value_in_two_worlds(self):
        """A cache keyed by identity, by cell id or by (cell, tx, asof) would hand the second world the first hash."""
        vec, i = self.lone()
        hashes = []
        for k in range(3):
            spec = copy.deepcopy(vec["world"])
            r = spec["receipts"][i]
            r["value"] = ("1%d.25" % k if r["type"] == "number" else "changed-%d" % k) if k else r["value"]
            world = formula.world_of(spec)
            cid = canon.sha256_hex(canon.jcs(r["cell"]))
            a = world.stored_answer(r["cell"]["fn_hash"], cid, max(r["tx"], r["asof"]))
            self.assertIs(a.receipt, r)
            self.assertEqual(a.hash, hash_by_reference(r))
            hashes.append(a.hash)
            del spec, world  # let the dicts go, so a reused id() would show
        self.assertEqual(len(set(hashes)), 3)


# ---------------------------------------------------------------------------------------------------------- (d)
@unittest.skipUnless(os.environ.get("DATUMESH_BENCH") == "1", "a benchmark: set DATUMESH_BENCH=1 to run it")
class Benchmark(unittest.TestCase):
    def test_print_timings(self):
        values = [json.loads(p.read_text(encoding="utf-8")) for p in VECTOR_FILES]
        receipts = [r for _, r in every_receipt()] * 20
        for label, f in (("jcs", canon.jcs), ("jcs_reference", reference())):
            t = time.perf_counter()
            for v in values:
                try:
                    f(v)
                except Exception:  # noqa: BLE001
                    pass
            t1 = time.perf_counter()
            for r in receipts:
                f({k: v for k, v in r.items() if k != "sig"})
            t2 = time.perf_counter()
            print(f"\n{label}: vector files {t1 - t:.2f} s, {len(receipts)} receipts {t2 - t1:.2f} s",
                  file=__import__("sys").stderr)


if __name__ == "__main__":
    unittest.main()
