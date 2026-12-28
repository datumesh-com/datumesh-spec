#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Vectors of the rows by value (provisional; SPEC.md 4.4, 8.2, 8.5, 10.1, 10.3, 15.12, 15.13): where(read, value).

The outputs are what tools/formula.py and tools/canon.py give. Every value, tx, asof and fuel, the rows an entry lists and
every code are also stated here by hand, from the text, and the build fails when the two differ.

    python3 tools/gen_vectors_rows_by_value.py         # write vectors/{formula,formula-eval,slice,receipt,entitlement,invalid}/*where-*
    python3 -c "import gen_vectors_rows_by_value"       # (from tools/) build them in memory: VECTORS

The world: rows with a date, an amount and an account, recorded by data.example.org. Its days are D1, D2 and D3; the instants
at which something is recorded are T1 to T5, one a day. Each evaluation vector tells what happened to the rows.
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))
import canon  # noqa: E402
import formula as F  # noqa: E402
import gen_formula as G  # noqa: E402

OUT = HERE.parent / "vectors"
VECTORS = []
R, Q = "data.example.org", "calc.example.net/q"
BOUND = "2026-01-01T00:00:00.000000Z"
T1, T2, T3, T4, T5 = (f"2026-02-0{i}T00:00:00.000000Z" for i in range(1, 6))
ASOF = "2026-06-01T00:00:00.000000Z"
D1, D2, D3 = "2026-03-01", "2026-03-02", "2026-03-03"
S = {"type": "string", "valid": False}
ONE = {"type": "number", "unit": "1"}
COUNT = {"type": "number", "unit": "count"}
EUR = {"type": "number", "unit": "EUR"}
day = {"d": {"type": "date", "valid": False}}
h = canon.function_hash


def text(v):
    return {"type": "string", "value": v}


def date(v):
    return {"type": "date", "value": v}


def num(v):
    return {"type": "number", "value": v}


def sig(args, ret):
    return {"args": args, "order": list(args), "returns": ret}


def stored(args, ret):
    return {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": sig(args, ret)}


FUNCTIONS = {
    f"{R}/date": stored({"id": S}, "date"),
    f"{R}/amount": stored({"id": S}, EUR),
    f"{R}/account": stored({"id": S}, "string"),
    f"{R}/line": stored({"doc": S, "no": S}, "string"),
    f"{R}/price": stored({"id": S, "ccy": S}, {"type": "number", "unit": {"arg": "ccy"}}),
    f"{R}/scan": stored({"id": S}, "blob"),
    f"{R}/twice": {"code": {"body": f"{R}/amount(id: id) * 2\n", "lang": "formula"}, "inputs": [f"{R}/amount"],
                   "signature": sig({"id": S}, EUR)},
}
FUNCTIONS[f"{R}/twice"] = F.define(f"{R}/twice", sig({"id": S}, EUR), f"{R}/amount(id: id) * 2",
                                   {"name": f"{R}/twice", "signature": sig({"id": S}, EUR), "functions": FUNCTIONS,
                                    "classes": {}, "aliases": {}})


def rec(fn, value, tx, asof=None, licence="CC-BY-4.0", **args):
    return F.stored_receipt(FUNCTIONS[f"{R}/{fn}"], f"{R}/{fn}", {k: text(v) for k, v in args.items()}, value, tx, asof,
                            licence=licence)


def gone(fn, tx, asof=None, **args):
    """A withdrawal of the cell (8.1)."""
    r = {k: v for k, v in rec(fn, date(D1), tx, asof, **args).items() if k not in ("sig", "type", "value")}
    r["withdrawn"] = "Recorded in error."
    return canon.sign_receipt(r, F.host_seed(R))


def full(source):
    """@name in a source is a name of data.example.org."""
    return source.replace("@", f"{R}/")


def add(id_, kind, description, error=None, **fields):
    vec = {"id": id_, "kind": kind, "description": "rows-by-value: " + description, "valid": error is None}
    vec.update(fields)
    if error is not None:
        vec["error"] = error
    vec = canon.copy_json(vec)
    got = canon.run_vector(vec)
    if got.get("error") != error:
        raise SystemExit(f"{id_}: expected {error}, the reference gives {got.get('detail', got)}")
    if error is None:
        for k in ("ast", "ast_sha256", "body", "inputs", "returns", "asof_dependent", "lineage", "tx", "receipt_asof",
                  "fuel_used", "receipt_hash", "value", "canonical", "sha256", "slice_id", "members_hash", "entry", "sig",
                  "level", "code", "entitled", "reason"):
            if k in got and k not in vec:
                vec[k] = got[k]
    bad = canon.check_vector(vec)
    if bad:
        raise SystemExit(f"{id_}: {bad}")
    VECTORS.append(vec)
    return vec


def env(args, ret):
    return {"name": Q, "signature": sig(args, ret), "functions": FUNCTIONS, "classes": {}, "aliases": {}}


def body(name, description, source, ret=COUNT, args=day, error=None):
    fields = {} if error else {"body": full(source) + "\n"}
    add(("invalid/formula-where-" if error else "formula/where-") + name, "formula", description, error, input=full(source),
        env=env(args, ret), **fields)


COUNT_OF_DAY = "count(where(@date(id: *), d))"
SUM_OF_DAY = "sum(for_each(@amount(id: *), where(@date(id: *), d)))"


def world(source, ret, receipts, args=day):
    d = F.define(Q, sig(args, ret), full(source), env(args, ret))
    fns = {n: {"bound": BOUND, "descriptor": x} for n, x in list(FUNCTIONS.items()) + [(Q, d)]}
    return {"functions": fns, "receipts": receipts}


def rows(listed):
    """The entries of a lineage by hand: (function, value or None, the member receipts)."""
    out = []
    for fn, value, members in listed:
        o = F.slice_object(h(FUNCTIONS[f"{R}/{fn}"]), f"{R}/{fn}", {"id": "*"})
        out.append(F.slice_entry(o if value is None else {"cell": o, "value": value}, [canon.receipt_hash(m) for m in members]))
    return sorted(out)


def value(name, description, receipts, want=None, on=D1, source=COUNT_OF_DAY, ret=COUNT, error=None, asof=ASOF, listed=None,
          tx=None, receipt_asof=None, fuel=None, args=None, decl=day):
    """An evaluation; want, tx, receipt_asof, fuel and the listed rows are stated by hand."""
    fields = {} if error else {"value": num(want), "tx": tx, "receipt_asof": receipt_asof}
    if fuel is not None:
        fields["fuel_used"] = fuel
    if listed is not None:
        fields["lineage"] = rows(listed)
    add(("invalid/formula-eval-where-" if error else "formula-eval/where-") + name, "formula-eval", description, error,
        world=world(source, ret, receipts, decl), cell={"fn": Q, "args": {"d": date(on)} if args is None else args}, asof=asof,
        **fields)


# ---------------------------------------------------------------------------
# What is read, and what it rests on.

a1, b1, c1 = rec("date", date(D1), T1, id="a"), rec("date", date(D1), T2, id="b"), rec("date", date(D2), T3, id="c")
body("count", "The rows dated one day: the canonical body is as written.", COUNT_OF_DAY)
body("for-each", "The other column of those rows.", SUM_OF_DAY, EUR)
body("range", "A range of the key beside the value.", 'count(where(@date(id: ["a".."b"]), d))')
# Fuel by hand (15.12): the nodes count, where, the read and d are 4; the slice read is 1 + the 2 rows found; count over them 2.
value("two-of-three", "a and b are dated D1, c D2. The entry lists a and b alone, and c counts for nothing: tx and asof are b's.",
      [a1, b1, c1], "2", listed=[("date", date(D1), [a1, b1])], tx=T2, receipt_asof=T2, fuel=4 + 3 + 2)
value("filter-the-same", "filter gives the same number, and rests on all three rows: its asof is c's.", [a1, b1, c1], "2",
      source="count(filter(@date(id: *), x -> x = d))", listed=[("date", None, [a1, b1, c1])], tx=T3, receipt_asof=T3)
value("none", "No row on D3, and none ever: an empty slice, whose entry says so. Nothing is an input, so tx is the convention's "
      "first instant and asof the binding's start.", [a1, b1, c1], "0", on=D3, listed=[("date", date(D3), [])],
      tx=F.MIN_INSTANT, receipt_asof=BOUND, fuel=4 + 1 + 0)
value("range", "Of the keys a to b.", [a1, b1, c1], "2", source='count(where(@date(id: ["a".."b"]), d))', tx=T2, receipt_asof=T2)
value("range-leaves-out", "a has the date and lies outside the range of the key.", [a1, b1, c1], "1",
      source='count(where(@date(id: ["b".."c"]), d))', tx=T2, receipt_asof=T2)
value("for-each-none", "The amounts at no rows: two empty entries, and a sum of 0, not a fault.", [a1, b1, rec("amount", num("10"), T1, id="a")],
      "0", on=D3, source=SUM_OF_DAY, ret=EUR, listed=[("date", date(D3), []), ("amount", None, [])], tx=F.MIN_INSTANT,
      receipt_asof=BOUND, fuel=6 + 1 + 1 + 0)
value("bound-key", "One key bound, one open: the lines of document x with this text.",
      [rec("line", text("t"), T1, doc="x", no="1"), rec("line", text("u"), T1, doc="x", no="2"),
       rec("line", text("t"), T2, doc="y", no="1")], "1", source='count(where(@line(doc: "x", no: *), "t"))', args={}, decl={},
      tx=T1, receipt_asof=T1)
am = [rec("amount", num(v), T1, id=k) for k, v in (("a", "10"), ("b", "5"), ("c", "7"))]
value("for-each-reads-only-these", "The amounts at the rows of D1: the second entry is the amounts' slice with two members, not three.",
      [a1, b1, c1] + am, "15", source=SUM_OF_DAY, ret=EUR,
      listed=[("date", date(D1), [a1, b1]), ("amount", None, [am[0], am[1]])], tx=T2, receipt_asof=T2,
      fuel=6 + 3 + 3 + 2)
value("for-each-with-a-filter", "One list that is not written as a where: the whole slice is read and listed, as for any for_each.",
      [a1, b1, c1] + am, "15", source="sum(for_each(@amount(id: *), filter(where(@date(id: *), d), x -> true)))", ret=EUR,
      listed=[("date", date(D1), [a1, b1]), ("amount", None, am)], tx=T2, receipt_asof=T2)
value("for-each-let", "A let name that stands for a where is not one written as a list: the whole slice is read and listed.",
      [a1, b1, c1] + am, "15", source="let r = where(@date(id: *), d) in sum(for_each(@amount(id: *), r))", ret=EUR,
      listed=[("date", date(D1), [a1, b1]), ("amount", None, am)], tx=T2, receipt_asof=T2)
value("for-each-amount-moved", "An amount of a row of another day, recorded at T4, is not read and its time does not count.",
      [a1, b1, c1] + am + [rec("amount", num("8"), T4, id="c")], "15", source=SUM_OF_DAY, ret=EUR,
      listed=[("date", date(D1), [a1, b1]), ("amount", None, [am[0], am[1]])], tx=T2, receipt_asof=T2)
value("for-each-row-without-amount", "b is dated D1 and has no amount: absent, never a smaller sum.", [a1, b1, am[0]], source=SUM_OF_DAY,
      ret=EUR, error="E_FORMULA_ABSENT")
value("for-each-amount-withdrawn", "The amount of b is withdrawn at T4, and the fallback stands in for the absent sum. The read that failed has no entry; "
      "yet the withdrawal counts for time, for before T4 there was a sum.", [a1, b1] + am[:2] + [gone("amount", T4, id="b")], "0",
      source=f"otherwise({SUM_OF_DAY}, 0 EUR)", ret=EUR, listed=[("date", date(D1), [a1, b1])], tx=T4, receipt_asof=T4)
value("number", "Equal by value, in the function's unit.", am, "1", source="count(where(@amount(id: *), 5 EUR))", args={}, decl={},
      tx=T1, receipt_asof=T1)

other = rec("date", text(D1), T3, id="c")
value("other-type-passed-over", "c is recorded with a text where a date is declared (8.1). A text is never equal to a date, so c is not of the "
      "rows and is not met.", [a1, b1, other], "2", listed=[("date", date(D1), [a1, b1])], tx=T2, receipt_asof=T2)
value("other-type-filter", "A filter over the same rows meets c.", [a1, b1, other], source="count(filter(@date(id: *), x -> x = d))",
      error="E_RETURN_TYPE")
value("number-worked-out", "A value worked out, 10 / 2, is the 5 that is recorded: equal by value, in canonical form.", am, "1",
      source="count(where(@amount(id: *), 10 EUR / 2))", args={}, decl={}, tx=T1, receipt_asof=T1)
value("order-key-first", "The read's arguments come before the value: the fault of the key is reported, not the value's.", [],
      source='count(where(@line(doc: text(1 / 0), no: *), text(ln(0))))', args={}, decl={}, error="E_FORMULA_DIV_ZERO")
value("order-value-next", "The value comes before the read: its fault is reported, with fuel that the read of three rows would exhaust.",
      am, source="count(where(@amount(id: *), ln(0) * 1 EUR))", args={}, decl={}, error="E_FORMULA_DOMAIN")

# ---------------------------------------------------------------------------
# A row that moves (15.13): it comes in, it leaves, and the departure.

a2 = rec("date", date(D2), T3, id="a")
value("came-in", "a moved from D1 to D2 at T3. The new day lists it, by the receipt of the move.", [a1, b1, a2], "1", on=D2,
      listed=[("date", date(D2), [a2])], tx=T3, receipt_asof=T3)
value("left", "The same move, seen from D1: only b is listed, recorded at T2, and the departure at T3 counts for tx and asof.",
      [a1, b1, a2], "1", listed=[("date", date(D1), [b1])], tx=T3, receipt_asof=T3)
value("left-before-asof", "Asked as of T2, before the move: a is there, and nothing of T3 counts.", [a1, b1, a2], "2", asof=T2,
      listed=[("date", date(D1), [a1, b1])], tx=T2, receipt_asof=T2)
value("left-empty", "The only row leaves: the receipt has an empty list and the time of the move.", [a1, a2], "0",
      listed=[("date", date(D1), [])], tx=T3, receipt_asof=T3)
value("departure-is-the-first-after", "a leaves D1 at T2, and is then moved about on other days at T3 and T4. Only T2 counts.",
      [a1, rec("date", date(D2), T2, id="a"), rec("date", date(D3), T3, id="a"), rec("date", date(D2), T4, id="a")], "0",
      tx=T2, receipt_asof=T2)
value("departure-recorded-again", "a leaves D1 at T2; its new date is recorded again unchanged at T3. The departure is still T2.",
      [a1, rec("date", date(D2), T2, id="a"), rec("date", date(D2), T3, id="a")], "0", tx=T2, receipt_asof=T2)
a_again = rec("date", date(D1), T2, id="a")
value("recorded-again-stays", "a is recorded again with the same date: no departure. The entry lists the later receipt, whose time "
      "counts as any member's.", [a1, a_again], "1", listed=[("date", date(D1), [a_again])], tx=T2, receipt_asof=T2)
back = [a1, rec("date", date(D2), T2, id="a"), rec("date", date(D1), T3, id="a")]
value("came-back", "a leaves D1 at T2 and is back at T3: a member again, by the receipt of T3; no departure counts.", back, "1",
      listed=[("date", date(D1), [back[2]])], tx=T3, receipt_asof=T3)
value("left-twice", "a leaves D1 at T2, comes back at T3 and leaves again at T4; at T5 it moves elsewhere. The departure is the "
      "second one, T4: not the first, and not the last version.",
      back + [rec("date", date(D3), T4, id="a"), rec("date", date(D2), T5, id="a")], "0", tx=T4, receipt_asof=T4)
value("changed-places", "a and b change places at T3 and T4: both days still have one row, and each shows the later of the member's "
      "time and the departure's.", [a1, rec("date", date(D2), T1, id="b"), rec("date", date(D2), T3, id="a"),
                                   rec("date", date(D1), T4, id="b")], "1", on=D2, tx=T4, receipt_asof=T4)
value("withdrawn", "b is withdrawn at T3: its departure is the withdrawal.", [a1, b1, gone("date", T3, id="b")], "1",
      listed=[("date", date(D1), [a1])], tx=T3, receipt_asof=T3)
value("withdrawn-elsewhere", "c, never dated D1, is withdrawn at T4: no departure from D1.",
      [a1, b1, c1, gone("date", T4, id="c")], "2", tx=T2, receipt_asof=T2)
value("withdrawn-after-leaving", "a leaves D1 at T2 and is withdrawn at T4: the departure is T2.",
      [a1, rec("date", date(D2), T2, id="a"), gone("date", T4, id="a")], "0", tx=T2, receipt_asof=T2)
value("signed-ahead", "a's move is recorded at T3 and answers from T5. As of T4 it is still there.",
      [a1, rec("date", date(D2), T3, T5, id="a")], "1", asof=T4, listed=[("date", date(D1), [a1])], tx=T1, receipt_asof=T1)
value("signed-ahead-has-come", "The same as of T5 and later: the departure's tx is T3 and its asof T5.",
      [a1, rec("date", date(D2), T3, T5, id="a")], "0", tx=T3, receipt_asof=T5)
value("overtaken", "A move recorded at T2 that would answer from T5 is overtaken by a later version of T3, which says D1 again: it never "
      "answers, so nothing leaves.", [a1, rec("date", date(D2), T2, T5, id="a"), rec("date", date(D1), T3, id="a")], "1", tx=T3,
      receipt_asof=T3)
value("two-departures", "a leaves by a version of T3 that answers from T5, b by one of T4 that answers at once. The latest tx is b's and the "
      "latest asof a's: each is taken by itself, not both from one departure.",
      [a1, b1, rec("date", date(D2), T3, T5, id="a"), rec("date", date(D2), T4, id="b")], "0", tx=T4, receipt_asof=T5)
value("departure-replaced", "a leaves D1 by a version of T2 that answers from T5. A second one, of T3, answers from T5 too and in its place: "
      "it is the departure, so it changes the receipt of D1 though it takes a from D2 to D3.",
      [a1, rec("date", date(D2), T2, T5, id="a"), rec("date", date(D3), T3, T5, id="a")], "0", tx=T3, receipt_asof=T5)
visit = [rec("date", date(D2), T1, id="a"), rec("date", date(D3), T4, id="a")]
value("before-a-late-visit", "a was dated D2 and is dated D3, and never D1: nothing counts for time.", visit, "0",
      listed=[("date", date(D1), [])], tx=F.MIN_INSTANT, receipt_asof=BOUND)
value("late-visit", "Recorded last, a version of T2 says that a was dated D1 from T2 on. What a answers now is what it was, D3; yet the "
      "receipt of D1 is another, for a left it at T4.", visit + [rec("date", date(D1), T2, id="a")], "0",
      listed=[("date", date(D1), [])], tx=T4, receipt_asof=T4)
value("late-visit-then", "The same as of T3: a is there.", visit + [rec("date", date(D1), T2, id="a")], "1", asof=T3, tx=T2,
      receipt_asof=T2)
value("late-order", "The move of T2 is given after versions of other rows with later times: which version answers counts, not the "
      "order of recording.", [a1, b1, c1, rec("date", date(D3), T2, id="a")], "1", listed=[("date", date(D1), [b1])], tx=T2,
      receipt_asof=T2)

# ---------------------------------------------------------------------------
# What is refused (15.13).

body("computed", "The function is computed: its values are not recorded.", "count(where(@twice(id: *), 10 EUR))", args={},
     error="E_FORMULA_UNBOUNDED")
body("no-open-key", "Every key is bound: that is a cell, not a list.", 'count(where(@date(id: "a"), d))', error="E_FORMULA_PLACEMENT")
body("not-a-read", "The first argument is a read.", "count(where(filter(@date(id: *), x -> true), d))", error="E_FORMULA_PLACEMENT")
body("other-type", "A text where dates are recorded.", 'count(where(@date(id: *), "2026-03-01"))', args={}, error="E_FORMULA_TYPE")
body("unit-varies", "The unit follows an open key, so the values have several.", "count(where(@price(id: *, ccy: *), 5))", args={},
     error="E_FORMULA_UNIT_UNKNOWN")
body("blob", "No reading by content.", 'count(where(@scan(id: *), @scan(id: "a")))', args={}, error="E_FORMULA_TYPE")
body("other-unit", "Pounds where euros are recorded.", "count(where(@amount(id: *), 5 GBP))", args={},
     error="E_FORMULA_UNIT_MISMATCH")
body("a-slice-as-value", "The value is one value.", "count(where(@date(id: *), @date(id: *)))", args={}, error="E_FORMULA_SLICE_VALUE")
body("no-value", "A value is needed.", "count(where(@date(id: *)))", args={}, error="E_FORMULA_ARITY")
body("in-a-lambda", "No read inside a lambda, a where included.", "count(filter(@date(id: *), x -> count(where(@date(id: *), x)) > 1))",
     args={}, error="E_FORMULA_LAMBDA_READ")

# ---------------------------------------------------------------------------
# The value slice as an object (4.4), and receipts over it (10.1 step 7.5 and 7.6).

CELL = F.slice_object(h(FUNCTIONS[f"{R}/date"]), f"{R}/date", {"id": "*"})
OBJ = {"cell": CELL, "value": date(D1)}


def slice_vec(name, description, o, error=None):
    add(("invalid/slice-where-" if error else "slice/where-") + name, "slice", description, error, input=json.dumps(o, indent=2))


slice_vec("value", "A value slice: a cell object with an open key, and a value.", OBJ)
slice_vec("range", "With a range.", {"cell": dict(CELL, args={"id": {"hi": "b", "lo": "a", "type": "string"}}), "value": date(D1)})
slice_vec("manifest", "Its manifest.", F.manifest(OBJ, [canon.receipt_hash(a1), canon.receipt_hash(b1)]))
slice_vec("no-open-key", "Its cell has no open or ranged key.", {"cell": dict(CELL, args={"id": text("a")}), "value": date(D1)}, "E_SLICE")
slice_vec("bad-value", "The value is checked as any typed scalar.", {"cell": CELL, "value": date("2026-02-30")}, "E_CANON_DATE")
slice_vec("bare-value", "The value is typed.", {"cell": CELL, "value": D1}, "E_SCHEMA")
slice_vec("of-a-value-slice", "A value slice of a value slice is no shape.", {"cell": OBJ, "value": date(D1)}, "E_SCHEMA")
slice_vec("further-member", "Exactly cell and value.", dict(OBJ, **{"from": T1}), "E_SCHEMA")


def receipt(name, description, r, recompute, error=None):
    kp = G.keypair(F.ENGINE_HOST)
    add(("invalid/receipt-where-" if error else "receipt/where-") + name, "receipt", description, error, input=json.dumps(r, indent=2),
        keypair=kp, keys=G.KEYS, recompute=recompute)


spec = world(COUNT_OF_DAY, COUNT, [a1, b1, c1])
w, ans = G._answer(spec, Q, {"d": date(D1)}, ASOF)
desc = spec["functions"][Q]["descriptor"]
receipt("rows", "Recomputed: every member listed is of the slice and states its value.", ans.receipt, G._recompute(w, desc, num("2")))
entry = F.slice_entry(OBJ, [canon.receipt_hash(x) for x in (a1, c1)])
wrong = G.engine_sign(dict({k: v for k, v in ans.receipt.items() if k != "sig"}, inputs=[entry], tx=T3, asof=T3, issued=T3))
receipt("member-of-another-value", "c is a cell of the slice and is dated D2: it does not belong to the rows of D1.", wrong,
        {"descriptor": desc, "inputs": {canon.receipt_hash(x): json.dumps(x) for x in (a1, c1)},
         "manifests": {entry: json.dumps(F.manifest(OBJ, [canon.receipt_hash(x) for x in (a1, c1)]))}, "value": num("2")},
        "E_SLICE_MEMBER")
whole = F.manifest(CELL, [canon.receipt_hash(x) for x in (a1, b1)])
rows_entry = ans.receipt["inputs"][0]
receipt("entry-of-another-slice", "The manifest of the whole list, with the very members, does not hash to the entry of the rows of D1.",
        ans.receipt, dict(G._recompute(w, desc, num("2")), manifests={rows_entry: json.dumps(whole)}), "E_INPUT_UNAVAILABLE")


def entitled(name, description, history, on, listed, when, want, reason, licence="CC-BY-4.0", declared=False, source=COUNT_OF_DAY,
             ret=COUNT):
    """10.3 over the figure of the day `on`, as evaluated over `history` and carrying `licence`. The rows its entries list and its time are
    stated by hand."""
    w, got = G._answer(world(source, ret, history), Q, {"d": date(on)}, ASOF)
    r = got.receipt
    if (r["inputs"], r["tx"], r["asof"]) != (rows(listed), *when):
        raise SystemExit(f"entitlement/where-{name}: {r['inputs']}, {r['tx']}, {r['asof']}")
    r = G.engine_sign(dict({k: v for k, v in r.items() if k != "sig"}, licence=licence))
    read = {canon.receipt_hash(m) for _, _, members in listed for m in members}
    add("entitlement/where-" + name, "entitlement", description, input=json.dumps(r, indent=2), keys=DECLARED if declared else G.KEYS,
        receipts={k: v for k, v in sorted(w.receipts.items()) if k in read},
        manifests={e: w.manifests[e] for e in r["inputs"]}, entitled=want, reason=reason)


CALC = "calc.example.net"
CLOSED = f"https://{R}/licences/restricted"
_doc = json.loads(G.KEYS[CALC]["https"]["body"])
_doc["declarations"] = {Q: [{"licence": CLOSED, "valid_from": "2020-01-01T00:00:00.000000Z"}]}
DECLARED = dict(G.KEYS, **{CALC: {"https": {"status": 200, "body": json.dumps(_doc, indent=2)}}})
# Only the licences of the rows listed count (8.5): c is restricted, a and b are open.
closed = rec("date", date(D2), T3, licence=CLOSED, id="c")
column = [a1, b1, closed]
D1_OPEN = [("date", date(D1), [a1, b1])]
entitled("restricted-elsewhere", "c is restricted and dated D2. The figure of D1 lists a and b, both open, and is open: c does not count.",
         column, D1, D1_OPEN, (T2, T2), True, "open")
entitled("restricted-here", "The figure of D2 lists c: its licence counts, and nothing declares it.", column, D2,
         [("date", date(D2), [closed])], (T3, T3), False, "not_declared")
entitled("restricted-here-declared", "The same declared for q: the figure carries c's licence.", column, D2,
         [("date", date(D2), [closed])], (T3, T3), True, "declared", CLOSED, True)
entitled("restricted-column-declared", "The figure of D1 lists open rows alone and carries the licence of c, which is dated D2. That it is "
         "declared for q changes nothing: the rows listed ask for CC-BY-4.0.", column, D1, D1_OPEN, (T2, T2), False, "licence_mismatch",
         CLOSED, True)
entitled("restricted-column-undeclared", "The same without a declaration.", column, D1, D1_OPEN, (T2, T2), False, "licence_mismatch", CLOSED)
entitled("restricted-column-filter", "With filter in place of where, the figure of D1 rests on every row, c too.", column, D1,
         [("date", None, column)], (T3, T3), False, "not_declared", source="count(filter(@date(id: *), x -> x = d))")
entitled("weaker-than-the-rows", "The rows listed ask for CC-BY-4.0: a figure under CC0-1.0 is a mismatch.", column, D1, D1_OPEN, (T2, T2),
         False, "licence_mismatch", "CC0-1.0")
entitled("stricter-open", "The rows listed ask for CC-BY-4.0 and the figure carries OGL-UK-3.0, which no row listed has: a mismatch.", column, D1,
         D1_OPEN, (T2, T2), False, "licence_mismatch", "OGL-UK-3.0")
came = rec("date", date(D1), T4, licence=CLOSED, id="c")
went = rec("date", date(D3), T5, licence=CLOSED, id="c")
entitled("restricted-moved-in", "c moves to D1 at T4: the figure of D1 lists it, and needs a declaration now.", column + [came], D1,
         [("date", date(D1), [a1, b1, came])], (T4, T4), False, "not_declared")
entitled("restricted-moved-in-declared", "The same declared for q.", column + [came], D1, [("date", date(D1), [a1, b1, came])], (T4, T4), True,
         "declared", CLOSED, True)
entitled("restricted-left-behind", "D2, which c has left at T4: an empty list, no licence. The departure counts for time alone.", column + [came], D2,
         [("date", date(D2), [])], (T4, T4), True, "no_inputs")
entitled("restricted-moved-out", "c leaves D1 at T5: the figure of D1 is open again. Its time is that of the move, and the licence of the "
         "version that moved c does not count.", column + [came, went], D1, D1_OPEN, (T5, T5), True, "open")
entitled("restricted-moved-out-kept", "The same figure still under c's licence: a mismatch, though it was right before T5.", column + [came, went],
         D1, D1_OPEN, (T5, T5), False, "licence_mismatch", CLOSED, True)
closed_c = rec("amount", num("7"), T1, licence=CLOSED, id="c")
amounts = [am[0], am[1], closed_c]
entitled("other-column-elsewhere", "The amounts at the rows of D1: the amount of c is restricted and c is dated D2, so it does not count.",
         [a1, b1, c1] + amounts, D1, [("date", date(D1), [a1, b1]), ("amount", None, amounts[:2])], (T2, T2), True, "open", source=SUM_OF_DAY,
         ret=EUR)
entitled("other-column-here", "The amounts at the rows of D2: the row's date is open, its amount is restricted and counts.",
         [a1, b1, c1] + amounts, D2, [("date", date(D2), [c1]), ("amount", None, [closed_c])], (T3, T3), False, "not_declared",
         source=SUM_OF_DAY, ret=EUR)
w2 = F.world_of(world(COUNT_OF_DAY, COUNT, [a1, b1, c1, rec("date", date(D2), T1[:-8] + "000001Z", id="a")]))
later = w2.get(Q, {"d": date(D1)}, ans.receipt["asof"])
again = dict(G._recompute(w2, desc, num("1"), later.receipt["inputs"]), inputs=dict(w.receipts, **w2.receipts),
             manifests=dict(w.manifests, **w2.manifests))
receipt("superseded", "A move of a, recorded late with an earlier time: evaluated again as of the receipt's asof, the same value slice "
        "has another member list, so the receipt is historical, not wrong.", ans.receipt, again)


def main():
    for vec in VECTORS:
        path = OUT / f"{vec['id']}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(vec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
