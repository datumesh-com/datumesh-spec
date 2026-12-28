# SPDX-License-Identifier: Apache-2.0
"""The rows whose value is this (provisional; SPEC 15.13, 8.2, 8.5, 10.3), what a vector cannot say:

* a random property against a plain oracle written here by hand from the text: which rows a `where` lists, and the time of
  its receipt, whatever was recorded late, signed ahead, withdrawn or recorded again;
* the receipt evaluated again as of its own asof is the same;
* which value slices one more version changes ("What a cell answers changes two value slices"): exactly those the text names,
  and never one of a value that no version of the cell recorded. A program that keeps figures lives by this rule;
* what is read and listed: a `let` name for a `where`, a lookup's bound, a read with a further open argument;
* the licences that count are those of the rows listed.

The names and the worlds are mine; the instants are the first seconds of one day."""

import random
import unittest
from decimal import Decimal

from helpers import canon  # noqa: F401
import formula as F  # noqa: E402

R, Q = "data.example.org", "calc.example.net/q"
BOUND = "2026-01-01T00:00:00.000000Z"
S = {"type": "string", "valid": False}
DAY = {"type": "date", "valid": False}
COUNT = {"type": "number", "unit": "count"}
VALUES = ("x", "y", "z")
OPEN, CLOSED = "CC-BY-4.0", f"https://{R}/licences/restricted"
LAST = 8  # the instants of a random world are 1 to LAST


def at(i):
    return f"2026-02-01T00:00:{i:02d}.000000Z"


def sig(args, ret):
    return {"args": args, "order": list(args), "returns": ret}


def stored(args, ret):
    return {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": sig(args, ret)}


FUNCTIONS = {
    f"{R}/kind": stored({"id": S}, "string"),
    f"{R}/part": stored({"id": S, "no": S}, "string"),
    f"{R}/state": stored({"on": DAY}, "string"),
}


def text(v):
    return {"type": "string", "value": v}


def recorded(fn, args, value, tx, asof=None, licence=OPEN):
    """A version; value None is a withdrawal."""
    r = F.stored_receipt(FUNCTIONS[f"{R}/{fn}"], f"{R}/{fn}", args, text(value or "x"), at(tx), at(asof or tx), licence=licence)
    if value is None:
        r = {k: v for k, v in r.items() if k not in ("sig", "type", "value")}
        r["withdrawn"] = "Recorded in error."
        r = canon.sign_receipt(r, F.host_seed(R))
    return r


def world(source, receipts, ret=COUNT, args=None):
    s = sig(args or {}, ret)
    d = F.define(Q, s, source.replace("@", f"{R}/"),
                 {"name": Q, "signature": s, "functions": FUNCTIONS, "classes": {}, "aliases": {}})
    return F.World({n: {"bound": BOUND, "descriptor": x} for n, x in list(FUNCTIONS.items()) + [(Q, d)]}, receipts)


def entry(fn, args, value, members):
    o = F.slice_object(canon.function_hash(FUNCTIONS[f"{R}/{fn}"]), f"{R}/{fn}", args)
    return F.slice_entry(o if value is None else {"cell": o, "value": text(value)}, [canon.receipt_hash(m) for m in members])


# ---- the oracle -------------------------------------------------------------------------------------------------------------------
# A version is (tx, asof, value), tx <= asof, value None for a withdrawal; no two of a cell have one tx. As of t the cell
# answers with the version of the latest tx among those with tx <= t and asof <= t: walked instant by instant, not by rule.

def answering(versions, t):
    there = [v for v in versions if v[1] <= t]
    return max(there) if there else None


def departure(versions, value, a):
    """The version that first answered after the last one with the value; None when the row is there, or never was."""
    line = [answering(versions, t) for t in range(1, a + 1)]
    had = [i for i, v in enumerate(line) if v is not None and v[2] == value]
    return None if not had or had[-1] == len(line) - 1 else line[had[-1] + 1]


def expected(history, value, a):
    """(the rows as (id, version), tx, asof) of the rows with the value as of a."""
    rows = [(k, answering(vs, a)) for k, vs in sorted(history.items())]
    rows = [(k, v) for k, v in rows if v is not None and v[2] == value]
    times = [v for _, v in rows] + [d for d in (departure(vs, value, a) for vs in history.values()) if d is not None]
    if not times:
        return rows, F.MIN_INSTANT, BOUND
    return rows, at(max(t[0] for t in times)), at(max(t[1] for t in times))


def random_versions(rng, n):
    txs = rng.sample(range(1, LAST + 1), n)
    return [(tx, rng.choice([tx, rng.randint(tx, LAST)]), rng.choice(VALUES + (None,))) for tx in txs]


RECEIPTS = {}


def receipt_of(k, v):
    if (k, v) not in RECEIPTS:
        RECEIPTS[k, v] = recorded("kind", {"id": text(k)}, v[2], v[0], v[1])
    return RECEIPTS[k, v]


def world_of(history, source="count(where(@kind(id: *), v))"):
    return world(source, [receipt_of(k, v) for k, vs in history.items() for v in vs], args={"v": S})


class AgainstTheOracle(unittest.TestCase):
    def test_the_rows_and_the_time(self):
        rng = random.Random(20261228)
        seen = {"departure": 0, "ahead": 0, "empty": 0, "apart": 0}
        for n in range(150):
            history = {k: random_versions(rng, rng.randint(0, 4)) for k in "abc"}
            if n % 10 == 0:  # two rows leave: the one whose version has the later tx does not have the later asof (rare by chance)
                p, q, r = sorted(rng.sample(range(3, LAST + 1), 3))
                history.update(a=[(1, 1, "x"), (p, r, "y")], b=[(2, 2, "x"), (q, q, "z")])
            w, plain = world_of(history), world_of(history, "count(filter(@kind(id: *), x -> x = v))")
            for a in (rng.randint(1, LAST), LAST):
                for value in VALUES:
                    where = f"world {n} {history} value {value} as of {a}"
                    rows, tx, asof = expected(history, value, a)
                    got = w.get(Q, {"v": text(value)}, at(a))
                    self.assertEqual(Decimal(got.receipt["value"]), len(rows), where)
                    self.assertEqual(got.receipt["inputs"],
                                     [entry("kind", {"id": "*"}, value, [receipt_of(k, v) for k, v in rows])], where)
                    self.assertEqual((got.receipt["tx"], got.receipt["asof"]), (tx, asof), where)
                    self.assertEqual(plain.get(Q, {"v": text(value)}, at(a)).receipt["value"], got.receipt["value"], where)
                    if asof != BOUND:  # evaluated again as of its own asof it gives itself
                        again = w.get(Q, {"v": text(value)}, asof)
                        self.assertEqual(canon.receipt_hash(again.receipt), canon.receipt_hash(got.receipt), where)
                    gone = [d for d in (departure(vs, value, a) for vs in history.values()) if d is not None]
                    seen["departure"] += bool(gone)
                    seen["empty"] += bool(gone) and not rows
                    seen["ahead"] += any(d[1] > d[0] for d in gone)
                    seen["apart"] += bool(gone) and max(d[:2] for d in gone)[1] < max(d[1] for d in gone)
        for what, count in seen.items():
            self.assertGreater(count, 3, f"the random worlds are blunt: {what}")

    def test_which_slices_one_more_version_changes(self):
        """The rule by which a kept figure is found (15.13): the value the new version records, that of every version it answers
        in place of, and where one of those was a departure, the value departed from."""
        rng = random.Random(28122026)
        seen = {"between": 0, "third": 0, "untouched": 0}
        for n in range(1500):
            before = random_versions(rng, rng.randint(1, 4))
            taken = {v[0] for v in before}
            tx = rng.choice([t for t in range(1, LAST + 1) if t not in taken])
            new = (tx, rng.choice([tx, rng.randint(tx, LAST)]), rng.choice(VALUES + (None,)))
            after = before + [new]
            there = [t for t in range(1, LAST + 1) if answering(after, t) == new]
            named = {new[2]} if there else set()
            for t in there:
                old = answering(before, t)
                named.add(old[2] if old else None)
                for value in VALUES:
                    if old is not None and departure(before, value, t) == old:
                        named.add(value)
            two = {new[2]} | {(answering(before, t) or (0, 0, None))[2] for t in there}
            changed = {value for value in VALUES for a in range(1, LAST + 1)
                       if expected({"a": before}, value, a) != expected({"a": after}, value, a)}
            where = f"case {n}: {before} and {new}"
            self.assertLessEqual(changed, named, where)
            self.assertLessEqual(changed, {v[2] for v in after}, where)  # "always enough"
            now = {(answering(x, LAST) or (0, 0, None))[2] for x in (before, after)}
            seen["between"] += bool(changed - now)  # as of now alone would have missed it
            seen["third"] += bool(changed - two)
            seen["untouched"] += bool(set(VALUES) - changed)
        for what, count in seen.items():
            self.assertGreater(count, 4, f"the random cases are blunt: {what}")

    def test_the_reference_agrees_on_a_visit_recorded_late(self):
        """b was y, then z. That it was x in between is recorded last. As of now b is z, as before; x's receipt is another."""
        before = {"b": [(1, 1, "y"), (6, 6, "z")]}
        after = {"b": before["b"] + [(3, 3, "x")]}
        for history, tx, asof in ((before, F.MIN_INSTANT, BOUND), (after, at(6), at(6))):
            got = world_of(history).get(Q, {"v": text("x")}, at(LAST)).receipt
            self.assertEqual((got["value"], got["tx"], got["asof"]), ("0", tx, asof))
        self.assertEqual(world_of(after).get(Q, {"v": text("x")}, at(4)).receipt["value"], "1")


class WhatIsRead(unittest.TestCase):
    KIND = [recorded("kind", {"id": text(k)}, v, 1) for k, v in (("a", "x"), ("b", "y"))]
    PART = [recorded("part", {"id": text(k), "no": text(no)}, "p", 2) for k, no in (("a", "1"), ("a", "2"), ("b", "1"))]

    def lineage(self, source, receipts):
        got = world(source, receipts).get(Q, {}, at(LAST)).receipt
        return got["value"], got["inputs"]

    def test_a_further_open_argument(self):
        """The cells at the lists' keys are all those recorded there, whatever their other open arguments."""
        value, inputs = self.lineage('count(for_each(@part(id: *, no: *), where(@kind(id: *), "x")))', self.KIND + self.PART)
        self.assertEqual(value, "2")
        self.assertEqual(inputs, sorted([entry("kind", {"id": "*"}, "x", self.KIND[:1]),
                                         entry("part", {"id": "*", "no": "*"}, None, self.PART[:2])]))

    def test_a_let_name_for_a_where_reads_the_whole_list(self):
        value, inputs = self.lineage('let r = where(@kind(id: *), "x") in count(for_each(@part(id: *, no: *), r))',
                                     self.KIND + self.PART)
        self.assertEqual(value, "2")
        self.assertEqual(inputs, sorted([entry("kind", {"id": "*"}, "x", self.KIND[:1]),
                                         entry("part", {"id": "*", "no": "*"}, None, self.PART)]))

    def test_a_bound_does_not_narrow(self):
        """last_before with a bound reads only the days within it, but over a `where` all the rows with the value."""
        on = [recorded("state", {"on": {"type": "date", "value": f"2026-03-{d}"}}, v, 1)
              for d, v in (("01", "x"), ("20", "x"), ("21", "y"))]
        _, inputs = self.lineage('count(where(@state(on: *), last_before(where(@state(on: *), "x"), 2026-03-22, 5 d)))', on)
        self.assertEqual(inputs, [entry("state", {"on": "*"}, "x", on[:2])])


class Licences(unittest.TestCase):
    def licences(self, receipts, value):
        w = world("count(where(@kind(id: *), v))", receipts, args={"v": S})
        got = w.get(Q, {"v": text(value)}, at(LAST)).receipt
        return canon.input_licences(got, w.receipts, w.manifests)

    def test_the_rows_listed_and_no_others(self):
        a = recorded("kind", {"id": text("a")}, "x", 1)
        c = recorded("kind", {"id": text("c")}, "y", 2, licence=CLOSED)
        moved_in = recorded("kind", {"id": text("c")}, "x", 3, licence=CLOSED)
        moved_out = recorded("kind", {"id": text("c")}, "z", 4, licence=CLOSED)
        self.assertEqual(self.licences([a, c], "x"), [OPEN])
        self.assertEqual(self.licences([a, c], "y"), [CLOSED])
        self.assertEqual(sorted(self.licences([a, c, moved_in], "x")), sorted([OPEN, CLOSED]))
        self.assertEqual(self.licences([a, c, moved_in], "y"), [])
        self.assertEqual(self.licences([a, c, moved_in, moved_out], "x"), [OPEN])


if __name__ == "__main__":
    unittest.main()
