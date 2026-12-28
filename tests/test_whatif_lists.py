# SPDX-License-Identifier: Apache-2.0
"""The what-if that reaches every list (provisional; SPEC 5.9): a random property that no vector can state. A scenario gives
the value, or the code, that the books give when the same changes are recorded: a value given as a new version, a cell removed,
or left out of `members`, as a withdrawal. WHATIF_ROUNDS asks for more rounds than the usual few.

And: overrides that contradict themselves are refused in every order, and what is refused is said by the cell alone, not by
which list it was written under."""

import os
import random
import unittest

from helpers import canon
import checks as C
import formula as F
import gen_vectors_whatif_lists as G

ROUNDS = int(os.environ.get("WHATIF_ROUNDS", 60))
CHANGED = "2026-05-01T00:00:00.000000Z"  # after every recorded row, before the instant asked
FIGURES = [("of_all", {}), ("two_ways", dict(G.ACC, **G.ON1)), ("by_day", {}), ("invoiced", {}), ("pages", {})]
FIGURES += [("of_account", {"account": G.num(a)}) for a in (1200, 1300)]
FIGURES += [(fn, {"on": G.day(d)}) for d in (1, 2) for fn in ("of_day", "rows_of", "prices_of")]
FIGURES += [("of_days", {"first": G.day(a), "last": G.day(b)}) for a, b in ((1, 1), (1, 2), (2, 3))]
FIGURES += [(fn, dict(G.row(1200, d, n))) for d in (1, 2) for n in (1, 2) for fn in ("amount",)]
FIGURES += [("latest", {"account": G.num(1200), "on": G.day(3)}), ("or_seven", {"account": G.num(1200), "n": G.num(1), "on": G.day(1)})]


def cells():
    out = [(G.cell("amount", **G.row(a, d, n)), "number") for a in (1200, 1300) for d in (1, 2, 3) for n in (1, 2)]
    for i in range(1, 5):
        out += [(G.cell(f, **{k: G.num(i)}), "number") for f, k in (("priced", "id"), ("invoice/net", "no"), ("page/figure", "n"))]
        out.append((G.cell("dated", id=G.num(i)), "date"))
    return out


CELLS = cells()


def value(rnd, kind):
    return G.day(rnd.randint(1, 3)) if kind == "date" else G.num(rnd.randint(-9, 99))


def lists_of(rnd, cell):
    """A slice the cell belongs to, some of its arguments open."""
    opened = rnd.sample(sorted(cell["args"]), rnd.randint(1, len(cell["args"])))
    return dict(cell, args={k: "*" if k in opened else v for k, v in cell["args"].items()})


def books(rnd):
    receipts = []
    for cell, kind in CELLS:
        name = f"{cell['ns']}/{cell['fn']}"
        d = G.B.functions[name]
        if rnd.random() < 0.6:
            receipts.append(F.stored_receipt(d, name, cell["args"], value(rnd, kind), G.T1))
            if rnd.random() < 0.15:
                receipts.append(withdrawn(d, name, cell, G.T2))
    return receipts


def withdrawn(d, name, cell, tx):
    r = {k: v for k, v in F.stored_receipt(d, name, cell["args"], G.num(0), tx).items() if k not in ("sig", "type", "value")}
    return canon.sign_receipt(dict(r, withdrawn="removed"), F.host_seed(G.H))


def held(receipts):
    """The recorded cells that have a value now."""
    last = {}
    for r in receipts:
        last[canon.cell_id(r["cell"])] = r
    return {i for i, r in last.items() if "withdrawn" not in r}


def change(rnd, receipts):
    """(the overrides, what each changed cell holds: a value, or None)."""
    changed, recorded = {}, held(receipts)
    for cell, kind in rnd.sample(CELLS, rnd.randint(1, 6)):
        changed[canon.cell_id(cell)] = (cell, None if rnd.random() < 0.35 else value(rnd, kind))
    out, slices = [], {}
    if rnd.random() < 0.4:  # the whole member set of one list: what it does not name is gone
        s = lists_of(rnd, rnd.choice(CELLS)[0])
        inside = [c for c, _ in CELLS if canon.is_slice_member(s, {"cell": c})]
        for c in inside:
            changed.setdefault(canon.cell_id(c), (c, None))
        out.append(G.all_of(s, *(G.given(c, changed[canon.cell_id(c)][1]) for c in inside if changed[canon.cell_id(c)][1])))
        changed = {i: x for i, x in changed.items() if x[1] or x[0] not in inside or i in recorded}
        members = {canon.cell_id(c) for c in inside}
        named = canon.slice_id(s)
    else:
        members, named = set(), None
    for i, (cell, v) in changed.items():
        if i in members or (v is None and i not in recorded):  # only a recorded cell can be removed
            continue
        if v and rnd.random() < 0.4:
            out.append(G.given(cell, v))
            continue
        for _ in range(rnd.choice((1, 1, 2))):  # under one list, or under two
            s = lists_of(rnd, cell)
            if canon.slice_id(s) == named:
                continue
            plus, minus = slices.setdefault(canon.slice_id(s), (s, {}, {}))[1:]
            (plus if v else minus)[i] = G.given(cell, v) if v else cell
    out += [G.under(s, plus.values(), minus.values()) for s, plus, minus in slices.values()]
    return G.canonical(out)


def answer(world, fn, args):
    try:
        return F.typed(world.get(f"{G.H}/{fn}", args, G.ASOF).value)
    except F.FormulaError as e:
        return e.code


class AsRecorded(unittest.TestCase):
    def test_a_scenario_is_what_the_books_would_give(self):
        rnd, seen = random.Random(1228), {}
        for k in range(ROUNDS):
            receipts = books(rnd)
            overrides = change(rnd, receipts)
            if not overrides:
                continue
            given, gone, slices = canon.whatif_cells(overrides)
            then = list(receipts)
            for cell, _ in CELLS:
                i, name = canon.cell_id(cell), f"{cell['ns']}/{cell['fn']}"
                if i in given:
                    then.append(F.stored_receipt(G.B.functions[name], name, cell["args"], given[i][1], CHANGED))
                elif i in gone or any(canon.is_slice_member(s, {"cell": cell}) for s in slices):
                    if i in held(receipts):
                        then.append(withdrawn(G.B.functions[name], name, cell, CHANGED))
            before = C.Walk(dict(G.WORLD, receipts=receipts))
            scenario = C.Walk(dict(G.WORLD, receipts=receipts), overrides)  # one world for all the figures
            recorded = C.Walk(dict(G.WORLD, receipts=then))
            for fn, args in FIGURES:
                want = answer(recorded, fn, args)
                with self.subTest(round=k, figure=fn, args=args):
                    self.assertEqual(answer(scenario, fn, args), want)
                kind = (want if isinstance(want, str) else "a value", want != answer(before, fn, args))
                seen[kind] = seen.get(kind, 0) + 1
        for kind in (("a value", True), ("E_FORMULA_ABSENT", True), ("E_FORMULA_NOT_COVERED", True)):
            self.assertGreater(seen.get(kind, 0), 5, f"the random changes are blunt: {kind} {seen}")


class Contradictions(unittest.TestCase):
    ADD, OTHER = G.under(G.A1200, [G.given(G.R4, G.num(40))]), G.under(G.D1, [G.given(G.R4, G.num(41))])

    def code(self, overrides):
        with self.assertRaises(canon.DatumeshError) as e:
            canon.whatif_cells(overrides)
        return e.exception.code

    def test_in_both_orders(self):
        remove, only = G.under(G.D1, minus=[G.R4]), G.all_of(G.D1, G.given(G.R1, G.num(1)))
        for pair, code in (([self.ADD, self.OTHER], "E_CANON_ARG_DUPLICATE"), ([self.ADD, remove], "E_SLICE_MEMBER"),
                           ([self.ADD, only], "E_SLICE_MEMBER"), ([G.given(G.R4, G.num(1)), only], "E_SLICE_MEMBER")):
            with self.subTest(code=code):
                self.assertEqual((self.code(pair), self.code(pair[::-1])), (code, code))

    def test_a_cell_of_another_list(self):
        self.assertEqual(self.code([G.under(G.A1300, [G.given(G.R4, G.num(1))])]), "E_SLICE_MEMBER")
        self.assertEqual(self.code([G.under(G.A1300, minus=[G.R4])]), "E_SLICE_MEMBER")

    def test_two_value_overrides_of_one_cell(self):
        for v in (1, 2):
            self.assertEqual(self.code([G.given(G.R4, G.num(1)), G.given(G.R4, G.num(v))]), "E_CANON_ARG_DUPLICATE")

    def test_the_same_is_no_contradiction(self):
        same = G.under(G.D1, [G.given(G.R4, G.num(40))])
        given, gone, slices = canon.whatif_cells([self.ADD, same, G.given(G.R4, G.num(40))])
        self.assertEqual((len(given), gone, slices), (1, set(), []))


if __name__ == "__main__":
    unittest.main()
