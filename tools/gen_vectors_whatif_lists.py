#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Vectors of the what-if that reaches every list (provisional; SPEC.md 5.9, 9.6, 15.13).

The outputs are what tools/canon.py and tools/checks.py give. Every figure and code is also stated here by hand, from the text,
and the build fails when the two differ.

    python3 tools/gen_vectors_whatif_lists.py    # write vectors/{checks/whatif-list-*,mesh/whatif-list-*,invalid/checks-whatif-list-*}
    python3 -c "import gen_vectors_whatif_lists"  # (from tools/) build them in memory: VECTORS

They are of the kind `checks` (16.10), whose worlds take overrides; the checks are beside the point in most of them. The form
of `not_recorded` is in tools/gen_vectors_class_layer.py, with the other whatif-cells vectors.

The world: `amount` (account, day, n) is recorded, r1 = 100 (1200, 1 March), r2 = 10 (1300, 1 March), r3 = 5 (1200, 2 March); r5 = 77 (1200, 3 March) was recorded and is withdrawn.
`dated` and `priced` are two columns of rows. `invoice` is a class whose invoices are those with a recorded `net`.
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))
sys.path.append(str(HERE.parent / "crosscheck"))
import canon  # noqa: E402
import formula as F  # noqa: E402
import gen_vectors as gv  # noqa: E402  (the fixtures; its main() is not run)
from gen_vectors_checks import ASOF, H, ONE, T0, T1, T2, Books, h, num, said, sig, word  # noqa: E402

OUT = HERE.parent / "vectors"
VECTORS = []
DATE = {"type": "date", "valid": False}
COUNT = {"type": "number", "unit": "count"}


def day(d):
    return {"type": "date", "value": f"2026-03-{d:02}"}


def add(id_, kind, description, error=None, **fields):
    vec = dict({"id": id_, "kind": kind, "description": "whatif-lists: " + description, "valid": error is None}, **fields)
    if error is not None:
        vec["error"] = error
    vec = canon.copy_json(vec)
    got = canon.run_vector(vec)
    if got.get("error") != error:
        raise SystemExit(f"{id_}: expected {error}, the reference gives {got}")
    bad = canon.check_vector(vec)
    if bad:
        raise SystemExit(f"{id_}: {bad}")
    VECTORS.append(vec)


B = Books()
B.stored("amount", {"args": {"account": dict(ONE, valid=False), "day": DATE, "n": dict(ONE, valid=False)},
                    "order": ["account", "day", "n"], "returns": ONE})
B.formula("of_account", sig("account"), "sum(@amount(account: account, day: *, n: *))")
B.formula("of_day", sig(on=DATE), "sum(@amount(account: *, day: on, n: *))")
B.formula("of_days", sig(first=DATE, last=DATE), "sum(@amount(account: *, day: [first..last], n: *))")
B.formula("of_all", sig(), "sum(@amount(account: *, day: *, n: *))")
B.formula("two_ways", sig("account", on=DATE), "@of_account(account: account) + @of_day(on: on)")
B.formula("twice", sig("account", "n", on=DATE), "@amount(account: account, day: on, n: n) * 2")
B.formula("or_seven", sig("account", "n", on=DATE), "otherwise(@amount(account: account, day: on, n: n), 7)")
B.formula("first_or_seven", sig("account", on=DATE), "otherwise(first(@amount(account: account, day: on, n: *)), 7)")
B.formula("latest", sig("account", on=DATE), "last_before(@amount(account: account, day: *, n: 1), on)")
B.formula("history", sig("account", "n", ret=COUNT, on=DATE), f"count(versions(@amount(account: account, day: on, n: n), {T0}, {T2}))")
B.stored("dated", sig("id", ret="date"), "dated").stored("priced", sig("id"), "priced")
B.formula("rows_of", sig(on=DATE, ret=COUNT), "count(where(@dated(id: *), on))")
B.formula("prices_of", sig(on=DATE), "sum(for_each(@priced(id: *), where(@dated(id: *), on)))")
B.formula("by_day", sig(), "max(group(@priced(id: *), @dated(id: *), sum))")
B.stored("invoice/net", sig("no"), "net").formula("invoice/gross", sig("no"), "@invoice/net(no: no) * 2")
B.cls("invoice", {"no": ONE}, ("gross", "net"), extent={"objects_from": ["net"]})
B.formula("invoiced", sig(), "sum(@invoice/gross(no: *))")
B.stored("page/figure", sig("n"), "figure").stored("page/said", sig("n", ret="string"), "said")
B.cls("page", {"n": ONE}, ("figure", "said"), checked_by={"figure": ["said"]})
B.formula("pages", sig(), "sum(@page/figure(n: *))")


def put(name, value, tx=T1, **args):
    B.receipts.append(F.stored_receipt(B.functions[f"{H}/{name}"], f"{H}/{name}", args, value, tx))


def row(account, d, n=1):
    return {"account": num(account), "day": day(d), "n": num(n)}


put("amount", num(100), **row(1200, 1))
put("amount", num(10), **row(1300, 1))
put("amount", num(5), **row(1200, 2))
for i, (d, v) in enumerate(((1, 100), (1, 20), (2, 3)), 1):
    put("dated", day(d), id=num(i))
    put("priced", num(v), id=num(i))
    put("invoice/net", num(v), no=num(i))
put("page/figure", num(1), n=num(1))
put("page/said", word("agreed"), n=num(1))
put("amount", num(77), **row(1200, 3))  # r5, withdrawn since
GONE = {k: v for k, v in B.receipts[-1].items() if k not in ("sig", "type", "value")}
B.receipts.append(canon.sign_receipt(dict(GONE, tx=T2, asof=T2, issued=max(T2, GONE["issued"]), withdrawn="entered twice"), F.host_seed(H)))
WORLD = B.world()


def cell(name, **args):
    ns, _, fn = f"{H}/{name}".rpartition("/")
    return {"args": args, "fn": fn, "fn_hash": h(B.functions[f"{H}/{name}"]), "ns": ns}


def given(c, v):
    return {"cell": c, "value": v}


def by_id(cells):
    return sorted(cells, key=lambda c: canon.cell_id(c.get("cell", c)))


def under(s, plus=(), minus=()):
    return {"add": by_id(plus), "remove": by_id(minus), "slice": s}


def all_of(s, *members):
    return {"members": by_id(members), "slice": s}


def canonical(overrides):
    return sorted(overrides, key=lambda o: canon.cell_id(o["cell"]) if "cell" in o else canon.slice_id(o["slice"]))


def case(name, why, overrides, fn, args, want, checks=None, **more):
    fields = dict({"world": WORLD, "cell": {"args": args, "fn": f"{H}/{fn}"}, "asof": ASOF, "overrides": canonical(overrides)}, **more)
    if isinstance(want, str):
        add(f"invalid/checks-whatif-list-{name}", "checks", why, want, **fields)
    else:
        add(f"checks/whatif-list-{name}", "checks", why, value=num(want), checks=checks or said("no_check"), **fields)


def amounts(**args):
    return cell("amount", **dict({"account": "*", "day": "*", "n": "*"}, **args))


A1200, A1300, D1 = amounts(account=num(1200)), amounts(account=num(1300)), amounts(day=day(1))
R1, R2, R3, R4, R5 = (cell("amount", **row(*r)) for r in ((1200, 1), (1300, 1), (1200, 2), (1200, 1, 2), (1200, 3)))
ON1, ON2 = {"on": day(1)}, {"on": day(2)}
ACC, ACC3 = {"account": num(1200)}, {"account": num(1300)}

# A row added under one list is in every list it belongs to.
PLUS = [under(A1200, [given(R4, num(40))])]
case("added", "Row r4 = 40 is added under account 1200. That account: 100 + 5 + 40.", PLUS, "of_account", ACC, 145)
case("added-day", "It is in the list of its day too, which no override names: 100 + 10 + 40.", PLUS, "of_day", ON1, 150)
case("added-range", "And in a range of days.", PLUS, "of_days", {"first": day(1), "last": day(1)}, 150)
case("added-other-range", "Not in one it is outside of.", PLUS, "of_days", {"first": day(2), "last": day(3)}, 5)
case("added-all", "And in the list of them all.", PLUS, "of_all", {}, 155)
case("added-two-ways", "A figure over two other figures: 145 + 150.", PLUS, "two_ways", dict(ACC, **ON1), 295)
case("added-other-account", "Account 1300 is as it was.", PLUS, "of_account", ACC3, 10)
case("given-not-recorded", "The same row by a value for its cell alone, which is recorded nowhere: it joins the same lists.",
     [given(R4, num(40))], "of_all", {}, 155)
case("given-recorded", "A value for a recorded row, in a list and in no other place: 1 + 10.", [given(R1, num(1))], "of_day", ON1, 11)
case("added-recorded", "A row added that is recorded already has the value given, and counts once.", [under(A1200, [given(R1, num(1))])],
     "of_day", ON1, 11)
case("given-alone-and-added", "Given by itself and, with the same value, under a list: once.", PLUS + [given(R4, num(40))], "of_all", {}, 155)
case("given-alone-twice", "Two value overrides of one cell are refused, also with one value.", [given(R4, num(40)), given(R4, num(40))], "of_all",
     {}, "E_CANON_ARG_DUPLICATE")
case("given-twice", "One row given the same value under two lists counts once.",
     [under(A1200, [given(R4, num(40))]), under(D1, [given(R4, num(40))])], "of_all", {}, 155)
case("added-lookup", "A lookup sees the row: the last at or before 9 March is the one added for the 5th.",
     [given(cell("amount", **row(1200, 5)), num(8))], "latest", dict(ACC, on=day(9)), 8)
case("added-no-version", "A row that is given has no history: versions() gives the versions recorded, and there is none.", PLUS, "history",
     dict(ACC, n=num(2), **ON1), 0)

# A row removed under one list is gone from every list, and read alone.
MINUS = [under(A1200, minus=[R1])]
case("removed-day", "Row r1 is removed under account 1200, and gone from its day.", MINUS, "of_day", ON1, 10)
case("removed-all", "And from the list of them all.", MINUS, "of_all", {}, 15)
case("removed-alone", "A formula that reads it alone finds no value, as after a withdrawal.", MINUS, "twice", dict(ACC, n=num(1), **ON1),
     "E_FORMULA_NOT_COVERED")
case("removed-not-caught", "otherwise() does not catch the read of one recorded cell that is not there (15.12), so nor this one.", MINUS,
     "or_seven", dict(ACC, n=num(1), **ON1), "E_FORMULA_NOT_COVERED")
case("removed-list-caught", "It catches a list that has nothing left.", MINUS, "first_or_seven", dict(ACC, **ON1), 7)
case("removed-lookup", "A lookup passes over it: on 9 March the last is still r3 of the 2nd, and without that, r1.", [under(A1200, minus=[R3])],
     "latest", dict(ACC, on=day(9)), 100)
case("removed-twice", "Removed under two lists is no contradiction.", MINUS + [under(D1, minus=[R1])], "of_all", {}, 15)
case("removed-not-recorded", "A row that is not there cannot be removed.", [under(A1200, minus=[R4])], "of_all", {}, "E_SLICE_MEMBER")
case("removed-withdrawn", "Nor one that is withdrawn.", [under(A1200, minus=[R5])], "of_all", {}, "E_SLICE_MEMBER")
case("given-withdrawn", "A withdrawn row given a value joins its lists again.", [given(R5, num(40))], "of_all", {}, 155)

# members gives the whole set of one list.
ONLY = [all_of(A1200, given(R3, num(7)))]
case("members-day", "Account 1200 has r3 = 7 and nothing else: r1, left out, is gone from its day.", ONLY, "of_day", ON1, 10)
case("members-all", "And from them all: 10 + 7.", ONLY, "of_all", {}, 17)
case("members-alone", "Read alone, it has no value.", ONLY, "twice", dict(ACC, n=num(1), **ON1), "E_FORMULA_NOT_COVERED")
case("members-new", "A member that is not recorded is in the other lists too: 10 + 40.", [all_of(A1200, given(R4, num(40)))], "of_day", ON1, 50)
case("members-empty", "An empty set: every row of the account is gone.", [all_of(A1200)], "of_all", {}, 10)

# The rows whose value is this, and the other columns of those rows.
DATED, PRICED = cell("dated", id="*"), cell("priced", id="*")
MOVED = [given(cell("dated", id=num(1)), day(2))]
case("where-left", "Row 1 is moved from the 1st to the 2nd: it leaves the rows of the one day,", MOVED, "prices_of", ON1, 20)
case("where-joined", "and is among those of the other: 3 + 100.", MOVED, "prices_of", ON2, 103)
FOURTH = [given(cell("dated", id=num(4)), day(2)), given(cell("priced", id=num(4)), num(1))]
case("where-added", "A fourth row, both its columns given.", FOURTH, "prices_of", ON2, 4)
case("where-added-count", "It is one of the two rows of that day.", FOURTH, "rows_of", ON2, 2)
case("where-added-no-price", "A row of that day with no price makes the sum absent, as a recorded one would.", FOURTH[:1], "prices_of", ON2,
     "E_FORMULA_ABSENT")
case("where-removed", "A row whose date is removed is on no day.", [under(DATED, minus=[cell("dated", id=num(1))])], "prices_of", ON1, 20)
case("group", "group follows: the 2nd has 3 + 200, and the 1st 120.",
     [given(cell("dated", id=num(4)), day(2)), given(cell("priced", id=num(4)), num(200))], "by_day", {}, 203)

# A class's objects are the keys its lists have in the scenario.
NET = cell("invoice/net", no="*")
case("object-added", "An invoice given a net exists, and is in the total over the invoices: 2 * (100 + 20 + 3 + 50).",
     [given(cell("invoice/net", no=num(9)), num(50))], "invoiced", {}, 346)
case("object-removed", "One whose net is removed does not: 2 * (20 + 3).", [under(NET, minus=[cell("invoice/net", no=num(1))])], "invoiced", {},
     46)
case("checks", "The checks on the way are those of the list as the scenario leaves it: the page added has one, and no word for it.",
     [given(cell("page/figure", n=num(2)), num(5))], "pages", {}, 6, said("not_checked", agreed=1, not_checked=1))

# Contradictions are refused.
case("two-values", "One cell with two values, by itself and under a list.", [given(R4, num(40)), under(A1200, [given(R4, num(41))])], "of_all", {},
     "E_CANON_ARG_DUPLICATE")
case("two-values-two-lists", "Or under two lists.", [under(A1200, [given(R4, num(40))]), under(D1, [given(R4, num(41))])], "of_all", {},
     "E_CANON_ARG_DUPLICATE")
case("given-and-removed", "A cell given a value and removed.", [given(R1, num(1)), under(A1200, minus=[R1])], "of_all", {}, "E_SLICE_MEMBER")
case("added-and-removed", "Added under one list and removed under another.", [under(A1200, [given(R4, num(40))]), under(D1, minus=[R4])], "of_all",
     {}, "E_SLICE_MEMBER")
case("given-and-left-out", "Given a value, and left out of the members of a list it belongs to.", [given(R1, num(1))] + ONLY, "of_all", {},
     "E_SLICE_MEMBER")
case("members-and-left-out", "A member of one list, and left out of the members of another it belongs to.",
     [all_of(A1200, given(R4, num(40))), all_of(D1, given(R2, num(10)))], "of_all", {}, "E_SLICE_MEMBER")
case("members-agree", "Two member lists that both have the row, with one value: 40 + 10.",
     [all_of(A1200, given(R4, num(40))), all_of(D1, given(R2, num(10)), given(R4, num(40)))], "of_all", {}, 50)

# The mesh document says which rule the mesh follows (9.6).
ENDPOINTS = {k: v for k, v in gv.MESH_ENDPOINTS.items() if k in canon.MESH_REQUIRED} | {"whatif": f"{gv.MB}/whatif"}
for name, why, value, out in [
    ("as-if-recorded", "The mesh says that its what-ifs give what the books would give.", "as_if_recorded", {"whatif_rule": "as_if_recorded"}),
    ("another-word", "Another value is read as the older rule, and the document stands.", "some_lists", {}),
    ("not-a-string", "Whatever it is.", {"as_if_recorded": True}, {}),
]:
    add(f"mesh/whatif-rule-{name}", "mesh", why, host=gv.MESH_HOST,
        env=gv.mesh_env(gv.mesh_doc() | {"endpoints": ENDPOINTS, "whatif_rule": value}), bindings=f"{gv.MB}/bindings", endpoints=ENDPOINTS, **out)


def main():
    for vec in VECTORS:
        path = OUT / f"{vec['id']}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(vec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
