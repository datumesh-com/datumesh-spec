# SPDX-License-Identifier: Apache-2.0
"""The word that stops (provisional; SPEC 15.12 "A formula that stops" and "What otherwise catches"), what a vector cannot say:

* a random property against a plain oracle written here by hand from the text: when a stop is REACHED by the oracle's
  order, the answer is E_FORMULA_STOP with that text and that cell, whatever `otherwise` stands around it;
* a function that cannot stop costs the steps the fuel table gives (counted by hand), as at 77d2347;
* the receipt of a caught fault in a list of a function that can stop recomputes at its own asof, and not a step before;
* `can stop`: by a name, through two functions, through a pinned read, and a function that reads itself.

The names (`f0`, `f1`, `q`) and the world are mine; every body and text is stated here by hand."""

import random
import unittest
from decimal import Decimal

from helpers import canon  # noqa: F401
import formula as F  # noqa: E402

C = "calc.example.net"
Q = f"{C}/q"
BOUND = "2026-01-01T00:00:00.000000Z"
T1, T2, T3 = (f"2026-02-0{i}T00:00:00.000000Z" for i in (1, 2, 3))
ASOF = "2026-06-01T00:00:00.000000Z"
ONE = {"type": "number", "unit": "1"}
K = {"k": {"type": "number", "unit": "1", "valid": False}}
LISTED = {"k": dict(K["k"], extent={"hi": "3", "lo": "1"})}
STATE_NAME = "data.example.org/state"
STATE = {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": {"args": K, "order": ["k"], "returns": ONE}}


def sig(args):
    return {"args": args, "order": list(args), "returns": ONE}


def num(v):
    return {"type": "number", "value": str(v)}


def states(values, times=(T1, T2, T3)):
    return [F.stored_receipt(STATE, STATE_NAME, {"k": num(i + 1)}, num(v), t)
            for i, (v, t) in enumerate(zip(values, times)) if v is not None]


class Built:
    """Functions defined one after the other, as a mesh would bind them."""

    def __init__(self):
        self.functions = {STATE_NAME: STATE}

    def define(self, name, source, args=LISTED, raw=False, **env):
        fq = f"{C}/{name}"
        source = source if raw else source.replace("@", C + "/")
        d = F.define(fq, sig(args), source, dict({"functions": self.functions, "aliases": {}}, **env))
        self.functions[fq] = d
        return d

    def world(self, receipts, fuel=10_000_000):
        spec = {n: {"bound": BOUND, "descriptor": d} for n, d in self.functions.items()}
        return F.World(spec, receipts, fuel=fuel)


def run(world, name="q", args=None):
    """(kind, payload) of the cell: ("v", Decimal) or ("fault", code) or ("stop", {"cell", "text"})."""
    try:
        a = world.get(f"{C}/{name}", args or {}, ASOF)
    except F.FormulaError as e:
        return ("stop", e.stop) if e.code == "E_FORMULA_STOP" else ("fault", e.code)
    return "v", Decimal(a.receipt["value"])


# ---- the oracle -------------------------------------------------------------------------------------------------------------------
# Results: ("v", int), ("fault", code) with code "div", "nc" (not covered: a recorded cell that is not there) or "absent", and
# ("stop", text, cell). State of line k: an int or None (not recorded).
# Layer 0 reads the state: plain `10 / s`, or stopper `if s = 2 then stop(..) else 10 / s`.
# A layer above reads the one below: add `+ 1`; stopper `if s = 5 then stop(..) else below`; wide `otherwise(sum(below(k: *)), 3)`.
# What otherwise catches (15.12): the code ABSENT (and EMPTY) only; a list of a computed function with a member without a value
# is ABSENT whatever that member's fault was; a stop is caught by nothing.
BASES = ("plain", "stopper")
UPPERS = ("add", "stopper", "wide")
CODES = {"div": "E_FORMULA_DIV_ZERO", "nc": "E_FORMULA_NOT_COVERED", "absent": "E_FORMULA_ABSENT"}


def base_source(kind, i):
    s = "data.example.org/state(k: k)"
    return {"plain": f"10 / {s}", "stopper": f'if {s} = 2 then stop("stop {i}") else 10 / {s}'}[kind]


def upper_source(kind, i):
    s, below = "data.example.org/state(k: k)", f"@f{i - 1}(k: k)"
    return {"add": f"{below} + 1", "stopper": f'if {s} = 5 then stop("stop {i}") else {below}',
            "wide": f"otherwise(sum(@f{i - 1}(k: *)), 3)"}[kind]


class Oracle:
    def __init__(self, state, kinds):
        self.state, self.kinds = state, kinds  # kinds[i]: the kind of layer i
        self.fault_then_stop = set()  # the layers whose list had a stop after an ordinary fault

    def can_stop(self, i):
        return self.kinds[i] == "stopper" or (i > 0 and self.can_stop(i - 1))

    def cell(self, i, k):
        s = self.state.get(k)
        kind = self.kinds[i]
        if i == 0:
            if s is None:
                return ("fault", "nc")
            if kind == "stopper" and s == 2:
                return ("stop", "stop 0", f"{C}/f0(k: {k})")
            return ("fault", "div") if s == 0 else ("v", 10 // s)
        if kind == "wide":
            r = self.listing(i - 1)
            return ("v", 3) if r == ("fault", "absent") else r
        if kind == "stopper":
            if s is None:
                return ("fault", "nc")
            if s == 5:
                return ("stop", f"stop {i}", f"{C}/f{i}(k: {k})")
            return self.cell(i - 1, k)
        r = self.cell(i - 1, k)
        return ("v", r[1] + 1) if r[0] == "v" else r

    def listing(self, i):
        """sum(f_i(k: *)): the members in key order, the rules of 15.12; ("v", sum), ("fault", "absent") or a stop."""
        seen_fault, total = False, 0
        for k in (1, 2, 3):
            r = self.cell(i, k)
            if r[0] == "stop":
                if seen_fault:
                    self.fault_then_stop.add(i)
                return r
            if r[0] == "fault":
                if not self.can_stop(i):
                    return ("fault", "absent")
                seen_fault = True
            else:
                total += r[1]
        return ("fault", "absent") if seen_fault else ("v", total)


def otherwise(r, fallback):
    return ("v", fallback) if r == ("fault", "absent") else r


def plus(a, b):
    """a + b: strict, in order: a result that is no value ends it, and the second is not looked at."""
    if a[0] != "v":
        return a
    b = b()
    return ("v", a[1] + b[1]) if b[0] == "v" else b


def top(o, form, f, g):
    return {
        "list": ("sum(@f%d(k: *))" % f, lambda: o.listing(f)),
        "caught": ("otherwise(sum(@f%d(k: *)), 7)" % f, lambda: otherwise(o.listing(f), 7)),
        "inside": ("otherwise(sum(@f%d(k: *)) + @f%d(k: 1), 7)" % (f, g),
                   lambda: otherwise(plus(o.listing(f), lambda: o.cell(g, 1)), 7)),
        "outside": ("@f%d(k: 1) + otherwise(sum(@f%d(k: *)), 7)" % (g, f),
                    lambda: plus(o.cell(g, 1), lambda: otherwise(o.listing(f), 7))),
        "cell": ("otherwise(@f%d(k: 2), 7)" % g, lambda: otherwise(o.cell(g, 2), 7)),
    }[form]


FORMS = ("list", "caught", "inside", "outside", "cell")


class Random(unittest.TestCase):
    def test_a_stop_that_is_reached_is_the_answer(self):
        rnd = random.Random(1225)
        counts = {"stop": 0, "value": 0, "fault": 0, "fault_then_stop": 0, "worlds": 0}
        for n in range(300):
            layers = rnd.randint(1, 3)
            kinds = [rnd.choice(BASES)] + [rnd.choice(UPPERS) for _ in range(layers - 1)]
            state = {k: rnd.choice((None, 0, 0, 1, 2, 2, 5, 5)) for k in (1, 2, 3)}
            state = {k: v for k, v in state.items() if v is not None}
            f, g = rnd.randrange(layers), rnd.randrange(layers)
            form = rnd.choice(FORMS)
            b = Built()
            b.define("f0", base_source(kinds[0], 0))
            for i in range(1, layers):
                b.define(f"f{i}", upper_source(kinds[i], i))
            o = Oracle(state, kinds)
            source, oracle = top(o, form, f, g)
            b.define("q", source, {})
            world = b.world(states([state.get(k) for k in (1, 2, 3)]))
            want = oracle()
            got = run(world)
            where = f"world {n}: {kinds} state {state} {source} oracle {want}"
            if want[0] == "stop":
                counts["stop"] += 1
                self.assertEqual(got[0], "stop", f"{where}: the engine gave {got}")
                self.assertEqual(got[1], {"cell": want[2], "text": want[1]}, where)
            elif want[0] == "v":
                counts["value"] += 1
                self.assertEqual(got, ("v", Decimal(want[1])), where)
            else:
                counts["fault"] += 1
                self.assertEqual(got, ("fault", CODES[want[1]]), where)
            counts["fault_then_stop"] += len(o.fault_then_stop)
            counts["worlds"] += 1
        # The run must have reached what it is about.
        self.assertGreaterEqual(counts["stop"], 40, counts)
        self.assertGreaterEqual(counts["fault_then_stop"], 15, f"a stop after an ordinary fault in one list: {counts}")
        self.assertGreaterEqual(counts["value"], 30, counts)
        self.assertGreaterEqual(counts["fault"], 10, counts)


# ---- the fuel of a function that cannot stop -------------------------------------------------------------------------------------
class Fuel(unittest.TestCase):
    """The fuel table (15.12), by hand: a function that cannot stop takes the steps it took, and the first fault ends its list."""

    def used(self, source, values, name="q", args=None, args_sig={}):
        b = Built()
        b.define("plain", "10 / data.example.org/state(k: k)")
        b.define("q", source, args_sig)
        w = b.world(states(values))
        w.get(f"{C}/{name}", args or {}, ASOF)
        return w.fuel_used

    def test_a_cell(self):
        # `10 / state(k: k)`: the division 1, 10 1, the read 1 + its argument 1 + the cell 1.
        self.assertEqual(self.used("@plain(k: 2)", (1, 4, 1)), 1 + 1 + 1 + 5, "the read 1, its argument 1, the cell 1, the body 5")

    def test_the_first_fault_ends_the_list_of_a_function_that_cannot_stop(self):
        # otherwise 1, sum 1, the slice read 1, member 1 = 5 (it faults), the fallback 7: 1.
        self.assertEqual(self.used("otherwise(sum(@plain(k: *)), 7)", (0, 1, 1)), 2 + 1 + 5 + 1)

    def test_a_whole_list(self):
        # sum 1, the slice read 1, three members 15, the slice read's charge 1 + 3, the aggregate over 3.
        self.assertEqual(self.used("sum(@plain(k: *))", (1, 2, 5)), 1 + 1 + 15 + (1 + 3) + 3)


# ---- the receipt -----------------------------------------------------------------------------------------------------------------
class Receipt(unittest.TestCase):
    """A fault caught in a list of a function that can stop rests on every member (8.2 rule 2)."""

    def build(self):
        b = Built()
        b.define("line", 'if data.example.org/state(k: k) = 2 then stop("Not in order") else 10 / data.example.org/state(k: k)')
        b.define("q", "otherwise(sum(@line(k: *)), 7)", {})
        return b

    def test_it_recomputes_at_its_own_asof_and_not_a_step_before(self):
        b = self.build()
        # Line 1 divides by zero. Line 3 was first recorded at T2 as 2 (a stop) and corrected at T3 to 1.
        t25 = "2026-02-02T12:00:00.000000Z"
        receipts = states((0, 1), (T1, T2)) + [
            F.stored_receipt(STATE, STATE_NAME, {"k": num(3)}, num(2), t25),
            F.stored_receipt(STATE, STATE_NAME, {"k": num(3)}, num(1), T3)]
        w = b.world(receipts)
        a = w.get(Q, {}, ASOF)
        self.assertEqual(a.receipt["value"], "7")
        self.assertEqual(a.asof, T3, "it rests on line 3's last version, though the fault was line 1's")
        again = b.world(receipts).get(Q, {}, a.asof)
        self.assertEqual((again.receipt["value"], again.receipt["inputs"]), (a.receipt["value"], a.receipt["inputs"]))
        # One microsecond before: line 3 was the stop.
        before = "2026-02-03T00:00:00.000000Z"
        self.assertEqual(before[:-2], T3[:-2])  # a day, so back one microsecond below
        one_less = "2026-02-02T23:59:59.999999Z"
        got = run_at(b.world(receipts), Q, one_less)
        self.assertEqual(got[0], "stop", got)
        self.assertEqual(got[1], {"cell": f"{C}/line(k: 3)", "text": "Not in order"})

    def test_a_member_not_yet_recorded_moves_the_asof(self):
        b = self.build()
        receipts = states((0, 1, 1))
        a = b.world(receipts).get(Q, {}, ASOF)
        self.assertEqual((a.receipt["value"], a.asof), ("7", T3))
        one_less = "2026-02-02T23:59:59.999999Z"  # a microsecond before line 3 was recorded
        got = b.world(receipts).get(Q, {}, one_less)
        self.assertEqual(got.receipt["value"], "7")
        self.assertNotEqual(got.asof, a.asof, "line 3 has no value there: it does not give the same receipt")


def run_at(world, name, asof):
    try:
        return "v", world.get(name, {}, asof)
    except F.FormulaError as e:
        return ("stop", e.stop) if e.code == "E_FORMULA_STOP" else ("fault", e.code)


# ---- can stop --------------------------------------------------------------------------------------------------------------------
class CanStop(unittest.TestCase):
    def setUp(self):
        self.b = Built()
        self.b.define("a", 'if data.example.org/state(k: k) = 2 then stop("x") else 1')
        self.b.define("plain", "10 / data.example.org/state(k: k)")

    def can(self, name):
        return self.b.world([]).can_stop(f"{C}/{name}", ASOF)

    def test_by_its_own_body(self):
        self.assertTrue(self.can("a"))
        self.assertFalse(self.can("plain"))

    def test_by_a_name_and_through_two_functions(self):
        self.b.define("b", "@a(k: k) + 1")
        self.b.define("c", "@b(k: k) + 1")
        self.b.define("d", "@plain(k: k) + 1")
        self.assertTrue(self.can("b"))
        self.assertTrue(self.can("c"), "through two functions")
        self.assertFalse(self.can("d"))

    def test_by_a_pinned_read(self):
        h = canon.function_hash(self.b.functions[f"{C}/a"])
        env = {"allow_pins": True, "by_hash": lambda x: next((d for d in self.b.functions.values() if canon.function_hash(d) == x), None)}
        self.b.define("p", f"{C}/a@{h}(k: k) + 1", raw=True, **env)
        self.assertTrue(self.can("p"), "a pinned read is that function")
        hp = canon.function_hash(self.b.functions[f"{C}/plain"])
        self.b.define("pp", f"{C}/plain@{hp}(k: k) + 1", raw=True, **env)
        self.assertFalse(self.can("pp"))

    def test_a_function_that_reads_itself_is_not_an_endless_loop(self):
        # Two bindings of one name, the later reading the earlier by its hash: the walk ends.
        d = dict(self.b.functions[f"{C}/plain"])
        w = self.b.world([])
        w.bind(f"{C}/self", {"code": {"body": f"{C}/self(k: k)", "lang": "formula"}, "inputs": [f"{C}/self"],
                             "signature": sig(LISTED)}, BOUND)
        self.assertFalse(w.can_stop(f"{C}/self", ASOF))
        w.bind(f"{C}/self2", {"code": {"body": f'if {C}/self2(k: k) = 1 then stop("x") else {C}/self2(k: k)', "lang": "formula"},
                              "inputs": [f"{C}/self2"], "signature": sig(LISTED)}, BOUND)
        self.assertTrue(w.can_stop(f"{C}/self2", ASOF))
        self.assertTrue(d)


if __name__ == "__main__":
    unittest.main()
