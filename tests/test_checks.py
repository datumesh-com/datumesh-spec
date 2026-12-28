# SPDX-License-Identifier: Apache-2.0
"""The checks beside a figure (provisional; SPEC 5.5, 16.1, 16.10), what a vector cannot say:

* a random property against a plain oracle written here by hand from the text: which checks stand on the way of a figure, how
  often each counts, and what they say together;
* the form of `checks`: for every small set of counts exactly one status passes, in the reference and in the schema alike;
* a walk that is cut short is `unfinished`, and never better than `not_checked`;
* a figure costs the same fuel, and has the same receipt, whether its class names checks or not.

The names (`page`, `a`, `b`, `total`) and the worlds are mine."""

import itertools
import json
import random
import unittest

from helpers import canon
import checks as C
import formula as F
from test_vectors import validator

H = "calc.example.net"
T0, T1 = "2026-01-01T00:00:00.000000Z", "2026-02-01T00:00:00.000000Z"
ASOF = "2026-06-01T00:00:00.000000Z"
ONE = {"type": "number", "unit": "1"}
NARG = dict(ONE, valid=False, extent={"hi": "4", "lo": "1"})
STEWARD = {"namespace": H, "process": f"https://{H}/classes/change"}
WORDS = ("agreed", "explained", "not_agreed", "something else", None)


def num(v):
    return {"type": "number", "value": str(v)}


def sig(ret=ONE, args=("n",)):
    return {"args": {a: NARG for a in args}, "order": list(args), "returns": ret}


def stored(note, ret=ONE):
    return {"code": {"body": note, "lang": "stored"}, "inputs": [], "signature": sig(ret)}


class Page:
    """A class `page` (key n): `base` recorded; `a` = base; `b(n)` reads a(n), and b(n - 1) while n > `floor`. Its two checks
    `left` and `right` are recorded words. `total` adds up b over 1 to 4, `bases` the recorded cells, `one` reads a(2) twice."""

    def __init__(self, floor, checked_by, said):
        self.functions, self.floor = {}, floor
        self.functions[f"{H}/page/base"] = stored("base")
        for c in ("left", "right"):
            self.functions[f"{H}/page/{c}"] = stored(c, "string")
        self.define("page/a", f"{H}/page/base(n: n) * 1")
        reads = f"{H}/page/a(n: n)"
        if floor < 4:
            self.functions[f"{H}/page/b"] = dict(stored("b"), code={"body": "", "lang": "stored"})  # to type its own read
            self.define("page/b", f"if n > {floor} then {reads} + {H}/page/b(n: n - 1) else {reads}")
        else:
            self.define("page/b", reads)
        self.define("total", f"sum({H}/page/b(n: *))", ())
        self.define("bases", f"sum({H}/page/base(n: *))", ())
        self.define("one", f"{H}/page/a(n: 2) + {H}/page/a(n: 2)", ())
        methods = {m: canon.function_hash(self.functions[f"{H}/page/{m}"]) for m in ("a", "b", "base", "left", "right")}
        d = {"keys": {"n": ONE}, "methods": methods, "order": ["n"], "steward": STEWARD}
        if checked_by:
            d["checked_by"] = checked_by
        self.cls = canon.define_class(f"{H}/page", d, {"functions": list(self.functions.values())})
        self.receipts = [F.stored_receipt(self.functions[f"{H}/page/base"], f"{H}/page/base", {"n": num(i)}, num(i), T1)
                         for i in range(1, 5)]
        for (c, i), w in said.items():
            if w is not None:
                self.receipts.append(F.stored_receipt(self.functions[f"{H}/page/{c}"], f"{H}/page/{c}", {"n": num(i)},
                                                      {"type": "string", "value": w}, T1))

    def define(self, name, source, args=("n",)):
        self.functions[f"{H}/{name}"] = F.define(f"{H}/{name}", sig(args=args), source, {"functions": self.functions, "aliases": {}})

    def world(self):
        return C.Walk({"functions": {n: {"bound": T0, "descriptor": d} for n, d in self.functions.items()}, "receipts": self.receipts,
                       "classes": {f"{H}/page": {"bound": T0, "descriptor": self.cls}}})

    def way(self, fn, n):
        """By hand: the checked cells (method, n) a figure passes."""
        if fn == "total":
            return set().union(*(self.way("b", i) for i in range(1, 5)))
        if fn == "bases":
            return {("base", i) for i in range(1, 5)}
        if fn == "one":
            return self.way("a", 2)
        if fn == "b":
            below = self.way("b", n - 1) if n > self.floor else set()
            return {("b", n)} | self.way("a", n) | below
        return {("a", n), ("base", n)} if fn == "a" else {(fn, n)}


def oracle(way, checked_by, said):
    cells = {(c, n) for m, n in way for c in checked_by.get(m, ())}
    got = [said.get(cell) for cell in cells]
    count = {w: got.count(w) for w in ("agreed", "explained", "not_agreed")}
    count["not_checked"] = len(got) - sum(count.values())
    status = next((w for w in ("not_agreed", "not_checked", "explained", "agreed") if count[w]), "no_check")
    out = dict(count, status=status)
    if count["not_agreed"]:
        out["first_not_agreed"] = sorted(f"{H}/page/{c}(n: {n})" for c, n in cells if said.get((c, n)) == "not_agreed")[:10]
    return out


class Random(unittest.TestCase):
    def test_the_checks_on_the_way(self):
        rnd, seen = random.Random(1228), {}
        for k in range(150):
            by = {m: sorted(rnd.sample(("left", "right"), rnd.randint(1, 2))) for m in ("a", "b", "base") if rnd.random() < 0.5}
            words = rnd.choice((WORDS, WORDS[:2], WORDS[:1], ("agreed", None)))
            said = {(c, n): rnd.choice(words) for c in ("left", "right") for n in range(1, 5)}
            page = Page(rnd.randint(1, 4), by, said)
            fn = rnd.choice(("total", "bases", "one", "a", "b", "base"))
            n = rnd.randint(1, 4)
            args = {} if fn in ("total", "bases", "one") else {"n": num(n)}
            name = f"{H}/{fn}" if not args else f"{H}/page/{fn}"
            _, got = C.checks_of(page.world(), name, args, ASOF)
            want = oracle(page.way(fn, n), by, said)
            self.assertEqual(got, want, f"world {k}: {fn} {n} floor {page.floor} {by} {said}")
            canon.check_checks(canon.parse_json(json.dumps(got), keep_integer_text=True))
            seen[want["status"]] = seen.get(want["status"], 0) + 1
        self.assertEqual(set(seen), {"agreed", "explained", "no_check", "not_agreed", "not_checked"}, seen)
        self.assertGreaterEqual(min(seen.values()), 5, seen)


class Form(unittest.TestCase):
    def test_exactly_one_status_passes(self):
        schema = validator("envelope").schema["properties"]["checks"]
        check = validator("envelope").evolve(schema=dict(schema, **{"$defs": validator("envelope").schema["$defs"]}))
        for agreed, explained, not_agreed, not_checked, unfinished in itertools.product((0, 2), (0, 1), (0, 1), (0, 3), (False, True)):
            passed = []
            for status in ("agreed", "explained", "no_check", "not_agreed", "not_checked"):
                c = {"agreed": agreed, "explained": explained, "not_agreed": not_agreed, "not_checked": not_checked, "status": status}
                if not_agreed:
                    c["first_not_agreed"] = ["a.example/f(k: 1)"]
                if unfinished:
                    c["unfinished"] = True
                try:
                    canon.check_checks(canon.parse_json(json.dumps(c), keep_integer_text=True))
                    ok = True
                except canon.DatumeshError as e:
                    self.assertEqual(e.code, "E_ENVELOPE")
                    ok = False
                self.assertEqual(check.is_valid(c), ok, c)
                passed += [status] * ok
            want = "not_agreed" if not_agreed else "not_checked" if not_checked or unfinished else \
                "explained" if explained else "agreed" if agreed else "no_check"
            self.assertEqual(passed, [want])

    def test_the_request_description_says_true_or_nothing(self):
        for v in (False, 1, "1", None):
            with self.assertRaises(ValueError):
                canon.check_request({"cell_id": "0" * 64, "checks": v})
        canon.check_request({"cell_id": "0" * 64, "checks": True})


class Unfinished(unittest.TestCase):
    def test_a_walk_cut_short_is_never_agreed(self):
        said = {(c, n): "agreed" for c in ("left", "right") for n in range(1, 5)}
        page = Page(4, {"a": ["left"]}, said)
        _, whole = C.checks_of(page.world(), f"{H}/total", {}, ASOF)
        self.assertEqual((whole["status"], whole["agreed"]), ("agreed", 4))
        for look_at in range(0, 13):  # total, four b, four a and four recorded ones: thirteen cells
            _, got = C.checks_of(page.world(), f"{H}/total", {}, ASOF, look_at=look_at)
            self.assertEqual((got["status"], got.get("unfinished")), ("not_checked", True), look_at)
            self.assertLessEqual(got["agreed"], 4)
        _, got = C.checks_of(page.world(), f"{H}/total", {}, ASOF, look_at=13)
        self.assertEqual(got, whole)


class Untouched(unittest.TestCase):
    def test_the_figure_is_the_same_with_and_without_checks(self):
        out = []
        for by in ({}, {"a": ["left"], "b": ["left", "right"]}):
            page = Page(1, by, {("left", 1): "not_agreed"})
            world = page.world()
            figure, _ = C.checks_of(world, f"{H}/total", {}, ASOF)
            plain = page.world().get(f"{H}/total", {}, ASOF)
            self.assertEqual(figure.hash, plain.hash)
            out.append((figure.hash, {n: canon.function_hash(d) for n, d in page.functions.items()}, canon.class_hash(page.cls)))
        self.assertEqual(out[0][:2], out[1][:2])
        self.assertNotEqual(out[0][2], out[1][2], "only the class has another hash")


if __name__ == "__main__":
    unittest.main()
