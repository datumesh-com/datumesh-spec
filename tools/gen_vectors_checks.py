#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Vectors of the checks beside a figure (provisional; SPEC.md 5.5, 16.1, 16.2, 16.10).

The outputs are what tools/canon.py and tools/checks.py give. Every figure, code, count, status and call is also stated here
by hand, from the text, and the build fails when the two differ.

    python3 tools/gen_vectors_checks.py         # write vectors/{class,subclass,describe,checks,envelope,batch,whatif-cells,invalid}/*checks-*
    python3 -c "import gen_vectors_checks"       # (from tools/) build them in memory: VECTORS

A kind of its own, `checks`: a world, a cell and an asof as in `formula-eval`, optionally `overrides` (5.9), `withheld` (the
calls of the check cells this reader may not receive), `elsewhere` (what another mesh says of the checks of its cells) and
`fuel` (of each request: the figure's and every check's); the outputs are `value` and `checks`.

The world: a class `ledger` (key account). `moved` is recorded and `noted` too; `movement` of a day is a formula over
`moved`; `bank_agrees` compares it with `bank`, `noted` says what a person has explained. `balance` adds up the days.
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
import generate_060 as g60  # noqa: E402  (the scenario fixtures, built in memory, never written)
import gen_vectors as gv  # noqa: E402  (the fixtures and keys; its main() is not run)
import subclass  # noqa: E402  (a class built on another, with the methods define makes)

OUT = HERE.parent / "vectors"
VECTORS = []
H = "books.example.org"
L = f"{H}/ledger"
T0, T1, T2, T3 = ("2026-01-01T00:00:00.000000Z", "2026-02-01T00:00:00.000000Z", "2026-03-01T00:00:00.000000Z",
                  "2026-04-01T00:00:00.000000Z")
ASOF = "2026-06-01T00:00:00.000000Z"
ONE = {"type": "number", "unit": "1"}
NUMBER = dict(ONE, valid=False)
STRING = {"type": "string", "valid": False}
KEY = {"account": {"type": "number", "unit": "1"}}
STEWARD = {"namespace": H, "process": f"https://{H}/classes/change"}
h = canon.function_hash


def num(v):
    return {"type": "number", "value": str(v)}


def word(v):
    return {"type": "string", "value": v}


def sig(*args, ret=ONE, **more):
    """Arguments that are numbers; day has the extent 1 to 4. more: another declaration."""
    decls = {a: dict(NUMBER, extent={"hi": "4", "lo": "1"}) if a == "day" else dict(NUMBER) for a in args}
    return {"args": dict(decls, **more), "order": list(args) + [a for a in more if a not in args], "returns": ret}


class Books:
    """Functions, classes and recorded cells. @name in a source is a name of this host."""

    def __init__(self):
        self.functions, self.classes, self.receipts = {}, {}, []

    def stored(self, name, s, note=""):
        self.functions[f"{H}/{name}"] = {"code": {"body": note, "lang": "stored"}, "inputs": [], "signature": s}
        return self

    def formula(self, name, s, source, method_of=None):
        env = {"functions": self.functions, "classes": self.classes, "aliases": {}}
        if method_of:
            env["method_of"] = f"{H}/{method_of}"
        self.functions[f"{H}/{name}"] = F.define(f"{H}/{name}", s, source.replace("@", H + "/"), env)
        return self

    def written(self, name, keys, methods, **more):
        return dict({"keys": dict(keys), "methods": {m: h(self.functions[f"{H}/{name}/{m}"]) for m in methods},
                     "order": list(keys), "steward": STEWARD}, **more)

    def cls(self, name, keys, methods, **more):
        self.classes[f"{H}/{name}"] = canon.define_class(f"{H}/{name}", self.written(name, keys, methods, **more),
                                                         self.env())
        return self

    def child(self, name, parent, formulas, hashes=(), **more):
        """A class built on another, as define makes it (16.3): the rebuilt methods and super_ are bound too."""
        sigs = self.functions
        source = dict({"keys": {}, "order": [], "parent": canon.class_hash(self.classes[f"{H}/{parent}"]), "steward": STEWARD,
                       "methods": dict({m: {"formula": f.replace("@", H + "/"), "signature": sigs[f"{H}/{parent}/{m}"]["signature"]}
                                        for m, f in formulas.items()}, **{m: h(sigs[f"{H}/{name}/{m}"]) for m in hashes})}, **more)
        got = subclass.define_subclass(f"{H}/{name}", source, {"functions": self.functions, "classes": self.classes, "aliases": {}})
        self.functions.update({f"{H}/{name}/{m}": d for m, d in got["methods"].items()})
        self.classes[f"{H}/{name}"] = got["flattened"]
        return self

    def env(self):
        return {"functions": list(self.functions.values()), "classes": list(self.classes.values()), "definer": H}

    def put(self, name, value, tx=T1, **args):
        self.receipts.append(F.stored_receipt(self.functions[f"{H}/{name}"], f"{H}/{name}",
                                              {a: num(v) for a, v in args.items()}, value, tx))
        return self

    def world(self, **classes):
        """classes: other bindings of a class, in place of the one from T0 on."""
        bound = {n: {"bound": T0, "descriptor": d} for n, d in self.classes.items()}
        bound.update({f"{H}/{n}": b for n, b in classes.items()})
        return {"classes": bound, "functions": {n: {"bound": T0, "descriptor": d} for n, d in self.functions.items()},
                "receipts": self.receipts}


DAY = ("account", "day")
AGREES = ('if this.movement(day) = this.bank(day) then "agreed" else '
          'if otherwise(sum(this.noted(day: [day..day])), 0) = this.movement(day) - this.bank(day) then "explained" else "not_agreed"')
METHODS = ("balance", "bank", "bank_agrees", "moved", "movement", "noted")


def ledger():
    b = Books()
    b.stored("ledger/moved", sig(*DAY)).stored("ledger/bank", sig(*DAY), "bank").stored("ledger/noted", sig(*DAY), "noted")
    b.formula("ledger/movement", sig(*DAY), "@ledger/moved(account: account, day: day) * 1")
    b.cls("ledger", KEY, ("bank", "moved", "movement", "noted"))
    b.formula("ledger/bank_agrees", sig(*DAY, ret="string"), AGREES, "ledger")
    b.formula("ledger/balance", sig("account"), "sum(this.movement(day: *))", "ledger")
    return b.cls("ledger", KEY, METHODS, checked_by={"movement": ["bank_agrees"]})


def days(b, account, moved, bank, noted=()):
    for name, values in (("moved", moved), ("bank", bank)):
        for i, v in enumerate(values):
            if v is not None:
                b.put(f"ledger/{name}", num(v), account=account, day=i + 1)
    for d, v in noted:
        b.put("ledger/noted", num(v), account=account, day=d)
    return b


def add(id_, kind, description, error=None, **fields):
    vec = {"id": id_, "kind": kind, "description": "checks: " + description, "valid": error is None}
    vec.update(fields)
    if error is not None:
        vec["error"] = error
    vec = canon.copy_json(vec)
    got = canon.run_vector(vec)
    if got.get("error") != error:
        raise SystemExit(f"{id_}: expected {error}, the reference gives {got.get('detail', got)}")
    if error is None:
        for k in ("flattened", "class_hash", "methods", "from_parent", "outcome", "trust", "receipt_hash", "results"):
            if k in got and k not in vec:
                vec[k] = got[k]
    bad = canon.check_vector(vec)
    if bad:
        raise SystemExit(f"{id_}: {bad}")
    VECTORS.append(vec)
    return vec


# ---- the class descriptor (16.1, 16.2, 16.10) -------------------------------------------------------------------------------------
B = ledger()
B.stored("ledger/filed", sig("account", "day", ret="string"), "filed")
B.stored("ledger/signed_off", sig("account", ret="string"), "signed off")
B.stored("ledger/by_currency", sig("account", "day", currency=STRING, ret="string"), "by currency")
B.stored("ledger/by_text_day", sig("account", day=STRING, ret="string"), "a day as text")
B.stored("ledger/in_pounds", sig("account", day=dict(NUMBER, unit="GBP"), ret="string"), "a day in pounds")
B.stored("ledger/yes", sig(*DAY, ret="boolean"), "yes")
B.stored("ledger/other_account", sig("account", ret={"classes": [L], "type": "string"}), "a key")
MORE = METHODS + ("filed", "signed_off")


def class_vector(name, description, checked_by, error=None, methods=MORE, want=None, **more):
    d = B.written("ledger", KEY, methods, **more)
    if checked_by is not None:
        d["checked_by"] = checked_by
    vec = add(("invalid/class-checks-" if error else "class/checks-") + name, "class", description, error, input=json.dumps(d),
              name=L, env=B.env())
    if error is None and json.loads(vec["flattened"]).get("checked_by") != want:
        raise SystemExit(f"{name}: {vec['flattened']}")
    return vec


ONE_CHECK = {"movement": ["bank_agrees"]}
class_vector("one", "A method with its check.", ONE_CHECK, want=ONE_CHECK)
TWO = {"balance": ["signed_off"], "movement": ["bank_agrees", "filed", "signed_off"]}
class_vector("several", "Three checks of one method, recorded and computed; one takes fewer arguments, and serves two methods.", TWO, want=TWO)
class_vector("of-a-check", "A check may have a check, and a recorded method may have one.",
             {"bank_agrees": ["filed"], "moved": ["bank_agrees"]}, want={"bank_agrees": ["filed"], "moved": ["bank_agrees"]})
for name, why, by, code in [
    ("empty", "It is absent when empty.", {}, "E_SCHEMA"),
    ("empty-list", "A method without a check is not named.", {"movement": []}, "E_SCHEMA"),
    ("not-an-object", "An object from a method to its checks.", ["bank_agrees"], "E_SCHEMA"),
    ("not-a-list", "A list, also of one.", {"movement": "bank_agrees"}, "E_SCHEMA"),
    ("not-ascending", "In ascending order.", {"movement": ["filed", "bank_agrees"]}, "E_CANON_SET"),
    ("twice", "Each once.", {"movement": ["bank_agrees", "bank_agrees"]}, "E_CANON_SET"),
    ("bad-name", "A check is a method's name.", {"movement": ["Bank"]}, "E_CANON_NAME"),
    ("unknown-check", "A check is a method of the class.", {"movement": ["tax_agrees"]}, "E_CLASS_MEMBER"),
    ("unknown-method", "So is what it checks.", {"turnover": ["bank_agrees"]}, "E_CLASS_MEMBER"),
]:
    class_vector(name, why, by, code)
class_vector("returns-boolean", "A check returns a string.", {"movement": ["yes"]}, "E_CLASS_MEMBER", MORE + ("yes",))
class_vector("returns-key", "A string that names an object is no word.", {"movement": ["other_account"]}, "E_CLASS_MEMBER",
             MORE + ("other_account",))
class_vector("foreign-argument", "currency is no argument of movement.", {"movement": ["by_currency"]}, "E_CLASS_MEMBER",
             MORE + ("by_currency",))
class_vector("argument-of-one-only", "balance takes no day: a check takes only arguments of each method it checks.",
             {"balance": ["bank_agrees"], "movement": ["bank_agrees"]}, "E_CLASS_MEMBER")
class_vector("argument-type", "day is a number in movement and text in the check.", {"movement": ["by_text_day"]}, "E_CLASS_MEMBER",
             MORE + ("by_text_day",))
class_vector("argument-unit", "day has another unit in the check.", {"movement": ["in_pounds"]}, "E_CLASS_MEMBER",
             MORE + ("in_pounds",))

# A class built on ledger (16.2): it adds, and never drops.
B.stored("tax_ledger/tax_agrees", sig(*DAY, ret="string"), "tax agrees")
B.formula("tax_ledger/movement", sig(*DAY), "@ledger/moved(account: account, day: day) * 2")
B.stored("tax_ledger/bank_agrees", sig(*DAY, ret="string"), "a better one")
B.stored("tax_ledger/of_country", sig("account", "country", ret="string"), "of a country")
PARENT = canon.class_hash(B.classes[L])


def child_vector(name, description, methods, checked_by, want=None, error=None, keys=None):
    d = B.written("tax_ledger", keys or {}, methods, parent=PARENT, **({} if checked_by is None else {"checked_by": checked_by}))
    vec = add(("invalid/class-checks-" if error else "class/checks-") + name, "class", description, error, input=json.dumps(d),
              name=f"{H}/tax_ledger", env=B.env())
    if error is None and json.loads(vec["flattened"])["checked_by"] != want:
        raise SystemExit(f"{name}: {vec['flattened']}")


child_vector("inherited", "A class built on another has its checks, for the method it overrides too.", ("movement",), None, ONE_CHECK)
child_vector("added", "The list is both classes' together, in order.", ("movement", "tax_agrees"), {"movement": ["tax_agrees"]},
             {"movement": ["bank_agrees", "tax_agrees"]})
child_vector("added-twice", "A check that the parent has already is there once.", ("movement",), ONE_CHECK, ONE_CHECK)
child_vector("added-method", "A check of a method that had none; both are the parent's.", (), {"moved": ["bank_agrees"]},
             {"moved": ["bank_agrees"], "movement": ["bank_agrees"]})
child_vector("overridden-check", "The check is overridden, and stays the check of its method.", ("bank_agrees",), None, ONE_CHECK)
child_vector("child-unknown", "A method that neither class has.", (), {"movement": ["nobody_agrees"]}, error="E_CLASS_MEMBER")
child_vector("child-key", "The child has a key more, which its check takes and the parent's movement does not.", ("of_country",),
             {"movement": ["of_country"]}, error="E_CLASS_MEMBER", keys={"country": {"type": "number", "unit": "1"}})

# A rebuilt method keeps the checks of the parent's, and the names that define makes stand in no checked_by (16.3).
S = ledger()
S.stored("ledger/total_agrees", sig("account", ret="string"), "total agrees")
S.classes = {}
S.cls("ledger", KEY, METHODS + ("total_agrees",), checked_by={"balance": ["total_agrees"], "movement": ["bank_agrees"]})
CHILD = {"keys": {}, "order": [], "parent": canon.class_hash(S.classes[L]), "steward": STEWARD,
         "methods": {"movement": {"formula": "super.movement(day) + 1", "signature": S.functions[f"{L}/movement"]["signature"]}}}
made = add("subclass/checks-rebuilt", "subclass", "movement is overridden, so balance and bank_agrees are rebuilt: the class's own "
           "now, with the checks they had.", input=json.dumps(CHILD), name=f"{H}/other_ledger",
           env={"functions": S.functions, "classes": S.classes, "aliases": {}})
if json.loads(made["flattened"])["checked_by"] != {"balance": ["total_agrees"], "movement": ["bank_agrees"]} \
        or set(made["from_parent"]) != {"balance", "bank_agrees"}:
    raise SystemExit(f"rebuilt: {made['from_parent']} {made['flattened']}")
OVER = dict(CHILD, methods={"balance": {"formula": "super.balance() + 1", "signature": S.functions[f"{L}/balance"]["signature"]},
                            "movement": CHILD["methods"]["movement"]})
add("invalid/subclass-checks-super-method", "subclass", "super_balance is a method that define makes here: it has no checks.", "E_CLASS_MEMBER",
    input=json.dumps(dict(OVER, checked_by={"super_balance": ["total_agrees"]})), name=f"{H}/other_ledger",
    env={"functions": S.functions, "classes": S.classes, "aliases": {}})

# describe (16.8): the descriptor holds it.
ANSWER = canon.describe_class(L, B.classes[L], B.functions)
add("describe/checks-class", "describe", "A class answer shows checked_by in its descriptor.", input=json.dumps(ANSWER),
    classes=B.classes, functions=list(B.functions.values()))
BAD = dict(B.classes[L], checked_by={"movement": []})
add("invalid/describe-checks-class-empty", "describe", "The descriptor keeps the rules of 16.1.", "E_DESCRIBE",
    input=json.dumps(dict(ANSWER, descriptor=BAD, class_hash=canon.class_hash(BAD))), classes={}, functions=[])


# ---- the checks of a figure (16.10) -----------------------------------------------------------------------------------------------
def said(status, agreed=0, explained=0, not_agreed=0, not_checked=0, first=None, unfinished=False):
    out = {"agreed": agreed, "explained": explained, "not_agreed": not_agreed, "not_checked": not_checked, "status": status}
    if first:
        out["first_not_agreed"] = first
    if unfinished:
        out["unfinished"] = True
    return out


def figure(name, description, b, fn, args, want, checks, error=None, asof=ASOF, world=None, **more):
    fields = {"world": world or b.world(), "cell": {"args": {a: num(v) for a, v in args.items()}, "fn": f"{H}/{fn}"},
              "asof": asof, **more}
    if error is None:
        fields.update(value=want if isinstance(want, dict) else num(want), checks=checks)
    add(("invalid/checks-" if error else "checks/") + name, "checks", description, error, **fields)


def agrees(day, account=1, cls="ledger", check="bank_agrees"):
    return f"{H}/{cls}/{check}(account: {account}, day: {day})"


# Account 1: day 1 agrees, day 2 differs by 50 and that is explained, day 3 differs by 50 and is not, day 4 has no statement.
FOUR = days(ledger(), 1, (100, 250, 1200, 7), (100, 200, 1250, None), [(2, 50)])
D = {"account": 1}
figure("agreed", "The figure's own check: the books moved as the bank did.", FOUR, "ledger/movement", dict(D, day=1), 100,
       said("agreed", agreed=1))
figure("explained", "They differ by the amount that is explained.", FOUR, "ledger/movement", dict(D, day=2), 250,
       said("explained", explained=1))
figure("not-agreed", "They differ, and nobody has explained it. The check is named by its call.", FOUR, "ledger/movement", dict(D, day=3), 1200,
       said("not_agreed", not_agreed=1, first=[agrees(3)]))
figure("no-value", "No statement for that day: the check reads a cell that is not there, and has no value.", FOUR, "ledger/movement",
       dict(D, day=4), 7, said("not_checked", not_checked=1))
figure("worst-of-all", "The balance has no check of its own; it passes the four days, and the worst word is its status.", FOUR,
       "ledger/balance", D, 1557, said("not_agreed", 1, 1, 1, 1, [agrees(3)]))
OLD_NOTE = days(ledger(), 1, (270, 0, 0, 0), (200, 0, 0, 0), [(1, 50)])
figure("explained-another-amount", "The difference was 50 and is 70 now: this check's formula compares amounts, so the old explanation "
       "no longer holds.", OLD_NOTE, "ledger/movement", dict(D, day=1), 270, said("not_agreed", not_agreed=1, first=[agrees(1)]))
GOOD = days(ledger(), 1, (1, 2, 3, 4), (1, 2, 3, 4))
figure("worst-agreed", "All four agree.", GOOD, "ledger/balance", D, 10, said("agreed", agreed=4))
figure("worst-explained", "One is explained: worse than agreed.", days(ledger(), 1, (1, 2, 3, 5), (1, 2, 3, 4), [(4, 1)]), "ledger/balance",
       D, 11, said("explained", 3, 1))
figure("worst-not-checked", "One is not checked: worse than explained.", days(ledger(), 1, (1, 2, 3, 5), (1, 2, None, 4), [(4, 1)]),
       "ledger/balance", D, 11, said("not_checked", 2, 1, 0, 1))
figure("reads-its-figure", "The check reads the figure it checks (as in every vector here), and that is no circle: the figure does not "
       "read the check. Asked for itself, the check is an ordinary figure, on a way with the one checked cell it reads.", FOUR,
       "ledger/bank_agrees", dict(D, day=1), word("agreed"), said("agreed", agreed=1))

# Other cells beside the ledger.
FOUR.formula("rows", sig("account"), "sum(@ledger/moved(account: account, day: *))")
FOUR.formula("twice", sig("account"), "@ledger/balance(account: account) + @ledger/movement(account: account, day: 3)")
FOUR.formula("chosen", sig("account"), "if account = 1 then @ledger/movement(account: account, day: 1) else @ledger/movement(account: account, day: 3)")
FOUR.formula("of_day", sig("day"), "10 / @ledger/movement(account: 2, day: day)")
FOUR.formula("fallback", sig(), "otherwise(sum(@of_day(day: [1..1])), 5)")
FOUR.put("ledger/moved", num(0), account=2, day=1).put("ledger/bank", num(3), account=2, day=1)
figure("short-cut", "The sum of the rows reads no checked cell: no check stands on its way, and that is said.", FOUR, "rows", D, 1557,
       said("no_check"))
figure("two-ways", "Day 3 is passed twice, by the balance and directly: its check counts once.", FOUR, "twice", D, 2757,
       said("not_agreed", 1, 1, 1, 1, [agrees(3)]))
figure("branch-not-chosen", "Only what the evaluation read is on the way: day 1, not day 3.", FOUR, "chosen", D, 100, said("agreed", agreed=1))
figure("a-read-that-was-caught", "The member of the list divides by zero, and the fallback is given: it rests on the movement it read, whose "
       "check does not agree.", FOUR, "fallback", {}, 5, said("not_agreed", not_agreed=1, first=[agrees(1, 2)]))
figure("a-cell-without-a-check", "bank is a method of the class, and has no check.", FOUR, "ledger/bank", dict(D, day=1), 100, said("no_check"))

# What a check says instead of a word.
W = Books()
W.stored("page/figure", sig("n")).stored("page/said", sig("n", ret="string"))
W.formula("page/divides", sig("n", ret="string"), 'if 1 / (n - n) = 1 then "agreed" else "explained"')
W.formula("page/stops", sig("n", ret="string"), 'if n = n then stop("The statement is not complete") else "agreed"')
W.formula("page/costly", sig("n", ret="string"), "if " + " + ".join(["1"] * 40) + ' = 40 then "agreed" else "not_agreed"')
for m in ("divides", "stops", "said", "costly"):
    W.formula(f"page/by_{m}", sig("n"), "@page/figure(n: n) * 1")
P = ("by_costly", "by_divides", "by_said", "by_stops", "costly", "divides", "figure", "said", "stops")
W.cls("page", {"n": {"type": "number", "unit": "1"}}, P,
      checked_by={f"by_{m}": [m] for m in ("divides", "stops", "said", "costly")})
WORDS = ("agreed", "Agreed", "not agreed", "not_checked", "", "not_agreed", "explained")
for i, w in enumerate(WORDS):
    W.put("page/figure", num(i + 1), n=i + 1).put("page/said", word(w), n=i + 1)
W.put("page/figure", num(9), n=9)
figure("fault", "The check divides by zero: the figure stays, and is not checked.", W, "page/by_divides", {"n": 1}, 1,
       said("not_checked", not_checked=1))
figure("stop", "The check stops (15.12): it takes nothing from the figure, which does not read it.", W, "page/by_stops", {"n": 1}, 1,
       said("not_checked", not_checked=1))
figure("limit", "The check runs out of the steps that were enough for the figure.", W, "page/by_costly", {"n": 1}, 1,
       said("not_checked", not_checked=1), fuel=30)
figure("limit-not-reached", "The same with steps enough.", W, "page/by_costly", {"n": 1}, 1, said("agreed", agreed=1))
figure("recorded", "A check may be recorded.", W, "page/by_said", {"n": 1}, 1, said("agreed", agreed=1))
figure("recorded-not-there", "And have no value.", W, "page/by_said", {"n": 9}, 9, said("not_checked", not_checked=1))
for i, name in ((2, "capital"), (3, "space"), (4, "not-checked"), (5, "empty")):
    figure(f"wrong-word-{name}", f"{WORDS[i - 1]!r} is none of the three words.", W, "page/by_said", {"n": i}, i, said("not_checked", not_checked=1))

# Recorded cells with checks of their own: cell 2 does not agree, cell 3 has no word, cell 4 is explained.
R = Books()
R.stored("page/figure", sig("n")).stored("page/said", sig("n", ret="string"))
R.cls("page", {"n": {"type": "number", "unit": "1"}}, ("figure", "said"), checked_by={"figure": ["said"]})
for i, w in ((1, "agreed"), (2, "not_agreed"), (3, None), (4, "explained")):
    R.put("page/figure", num(i * 10), n=i)
    if w:
        R.put("page/said", word(w), n=i)
R.formula("one", sig("n"), "@page/figure(n: n) + 1").formula("all", sig(), "sum(@page/figure(n: *))")
R.formula("some", sig(), "sum(@page/figure(n: [3..4]))")
R.formula("history", sig(), f"last(versions(@page/figure(n: 2), {T0}, {T3}))")
SAID2 = [f"{H}/page/said(n: 2)"]
figure("recorded-figure", "A recorded figure, asked for itself.", R, "page/figure", {"n": 1}, 10, said("agreed", agreed=1))
figure("recorded-input", "A recorded cell that a formula reads.", R, "one", {"n": 2}, 21, said("not_agreed", not_agreed=1, first=SAID2))
figure("recorded-list", "The members of a list of recorded cells, each with its check.", R, "all", {}, 100, said("not_agreed", 1, 1, 1, 1, SAID2))
figure("recorded-range", "Only the members that were read: 3 and 4.", R, "some", {}, 70, said("not_checked", explained=1, not_checked=1))
figure("recorded-versions", "The recorded cell whose versions a formula reads, once.", R, "history", {}, 20,
       said("not_agreed", not_agreed=1, first=SAID2))

# More than ten that do not agree: the calls in ascending order of their text.
M = Books()
M.stored("page/said", sig("n", ret="string")).formula("page/value", sig("n"), "n * 1")
M.functions[f"{H}/page/value"] = F.define(f"{H}/page/value", dict(sig("n"), args={"n": dict(NUMBER, extent={"hi": "12", "lo": "1"})}), "n * 1",
                                          {"functions": {}, "aliases": {}})
M.formula("all", sig(), "sum(@page/value(n: *))")
M.cls("page", {"n": {"type": "number", "unit": "1"}}, ("said", "value"), checked_by={"value": ["said"]})
for i in range(1, 13):
    M.put("page/said", word("not_agreed"), n=i)
figure("first-ten", "Twelve do not agree: ten are named, in the order of the text of their calls (1, 10, 11, 12, 2, ...).", M, "all", {}, 78,
       said("not_agreed", not_agreed=12, first=[f"{H}/page/said(n: {n})" for n in (1, 10, 11, 12, 2, 3, 4, 5, 6, 7)]))

# A class built on another. The parent checks movement with bank_agrees and filed (recorded). tax_ledger writes a movement of its
# own; added_ledger only adds a check for balance.
K = days(ledger(), 1, (10, 20, 30, 40), (10, 20, 30, 41))
K.stored("ledger/filed", sig(*DAY, ret="string"), "filed").classes.clear()
K.cls("ledger", KEY, METHODS + ("filed",), checked_by={"movement": ["bank_agrees", "filed"]})
K.stored("tax_ledger/tax_agrees", sig(*DAY, ret="string"), "tax agrees")
K.stored("added_ledger/total_agrees", sig("account", ret="string"), "total agrees")
K.child("tax_ledger", "ledger", {"movement": "@ledger/moved(account: account, day: day) * 1 + 1"}, ("tax_agrees",),
        checked_by={"movement": ["tax_agrees"]})
K.child("added_ledger", "ledger", {}, ("total_agrees",), checked_by={"balance": ["total_agrees"]})
K.formula("of_tax", sig("account"), "@tax_ledger(account).movement(day: 4)")
K.formula("of_balance", sig("account"), "@added_ledger(account).balance()")
K.put("tax_ledger/tax_agrees", word("explained"), account=1, day=4).put("ledger/filed", word("not_agreed"), account=1, day=4)
K.put("added_ledger/total_agrees", word("not_agreed"), account=1)
figure("subclass-own", "movement is the subclass's own. tax_agrees, which it added, says explained; bank_agrees, rebuilt for it, compares its "
       "41 with the bank's 41 and agrees; filed, which it inherits, is the parent's cell and does not agree.", K, "of_tax", D, 41,
       said("not_agreed", 1, 1, 1, 0, [agrees(4, check="filed")]))
figure("subclass-inherited", "balance is inherited, so the cell read is the parent's, and its checks are the parent's: total_agrees, which the "
       "subclass added for balance, is not on the way.", K, "of_balance", D, 100,
       said("not_agreed", 3, 0, 2, 3, [agrees(4), agrees(4, check="filed")]))

# The parent is defined anew at T2, with a check more, and tax_ledger again only at T3.
OLD = {n: K.classes[f"{H}/{n}"] for n in ("ledger", "tax_ledger")}
K.stored("ledger/signed_off", sig(*DAY, ret="string"), "signed off").put("ledger/signed_off", word("agreed"), account=1, day=4)
K.cls("ledger", KEY, METHODS + ("filed", "signed_off"), checked_by={"movement": ["bank_agrees", "filed", "signed_off"]})
K.child("tax_ledger", "ledger", {"movement": "@ledger/moved(account: account, day: day) * 1 + 1"}, ("tax_agrees",),
        checked_by={"movement": ["tax_agrees"]})
KW = K.world(**{n: [{"bound": T0, "descriptor": OLD[n]}, {"bound": t, "descriptor": K.classes[f"{H}/{n}"]}]
                for n, t in (("ledger", T2), ("tax_ledger", T3))})
figure("parent-defined-anew", "The parent has a new definition, and the subclass still names the old one, to which no name is bound: filed, "
       "which it inherits, cannot be found and is not checked. The other two answer as before, and the parent's new check is not there yet.",
       K, "tax_ledger/movement", dict(D, day=4), 41, said("not_checked", 1, 1, 0, 1), asof=T2, world=KW)
figure("subclass-defined-again", "The subclass is defined again: filed is found and does not agree, and signed_off, which the parent added, "
       "is there.", K, "tax_ledger/movement", dict(D, day=4), 41, said("not_agreed", 2, 1, 1, 0, [agrees(4, check="filed")]), asof=T3, world=KW)

# An override answers for the cell it corrects (16.10). The parent's day 1 is 100 and the bank's 110.
V = days(ledger(), 1, (100, 100, None, None), (110, 110, None, None))
V.child("mended_ledger", "ledger", {"movement": "super.movement(day) + 10"})
V.child("spoiled_ledger", "ledger", {"movement": "super.movement(day) + 1"})
V.child("shifted_ledger", "ledger", {"movement": "super.movement(day: day - 1) + 10"})
V.child("mended_twice", "mended_ledger", {"movement": "super.movement(day) + 0"})
V.formula("both", sig("account"), "@mended_ledger/movement(account: account, day: 1) + @ledger/movement(account: account, day: 1)")
D1 = dict(D, day=1)
figure("super-agreed", "The parent's 100 does not agree with the bank's 110; the override adds 10 and agrees. It answers for the cell it "
       "corrects.", V, "mended_ledger/movement", D1, 110, said("agreed", agreed=1))
figure("super-not-agreed", "Corrected, and still another figure: the check named is the class's own.", V, "spoiled_ledger/movement", D1, 101,
       said("not_agreed", not_agreed=1, first=[agrees(1, cls="spoiled_ledger")]))
figure("super-and-direct", "The parent's cell is also read directly: on that way its check counts.", V, "both", D, 210,
       said("not_agreed", agreed=1, not_agreed=1, first=[agrees(1)]))
figure("super-other-arguments", "Day 2 of the override reads day 1 of the parent: another figure, whose check counts.", V,
       "shifted_ledger/movement", dict(D, day=2), 110, said("not_agreed", agreed=1, not_agreed=1, first=[agrees(1)]))
figure("super-two-levels", "An override of an override: the last one answers for both.", V, "mended_twice/movement", D1, 110,
       said("agreed", agreed=1))
U = Books()
U.stored("page/raw", sig("n")).stored("page/raw_said", sig("n", ret="string"), "raw").stored("page/said", sig("n", ret="string"))
U.formula("page/value", sig("n"), "@page/raw(n: n) * 1")
U.cls("page", {"n": {"type": "number", "unit": "1"}}, ("raw", "raw_said", "said", "value"), checked_by={"raw": ["raw_said"], "value": ["said"]})
U.child("mended_page", "page", {"value": "super.value() + 1"})
U.put("page/raw", num(1), n=1).put("page/said", word("agreed"), n=1).put("page/raw_said", word("not_agreed"), n=1)
figure("super-below", "What lies below the parent's cell counts: the raw figure it reads does not agree.", U, "mended_page/value", {"n": 1}, 2,
       said("not_agreed", agreed=1, not_agreed=1, first=[f"{H}/page/raw_said(n: 1)"]))

# As of the past.
A = Books()
A.stored("page/moved", sig("n")).stored("page/said", sig("n", ret="string")).formula("page/value", sig("n"), "@page/moved(n: n) * 1")
N = {"n": {"type": "number", "unit": "1"}}
A.cls("page", N, ("moved", "said", "value"))
BEFORE = A.classes[f"{H}/page"]
A.cls("page", N, ("moved", "said", "value"), checked_by={"value": ["said"]})
BINDINGS = [{"bound": T0, "descriptor": BEFORE}, {"bound": T2, "descriptor": A.classes[f"{H}/page"]}]
A.formula("then", sig("n"), f"asof(@page/value(n: n), {T2}) + @page/value(n: n) * 0")
A.formula("two_ways", sig("n"), "if @page/moved(n: n) = 5 then 0 else @page/value(n: @page/moved(n: n))")
A.put("page/moved", num(5), n=1).put("page/said", word("not_agreed"), n=1).put("page/said", word("agreed"), tx=T3, n=1)
A.put("page/moved", num(2), tx=T1, n=2).put("page/moved", num(7), tx=T3, n=2)
A.put("page/moved", num(8), n=7).put("page/said", word("agreed"), n=2).put("page/said", word("not_agreed"), n=7)
AW = A.world(page=BINDINGS)
figure("asof-before-the-check", "As of a day before the class had the check: none on the way.", A, "page/value", {"n": 1}, 5, said("no_check"),
       asof=T1, world=AW)
figure("asof-then", "Later the class has it, and the check answers as of the same instant.", A, "page/value", {"n": 1}, 5,
       said("not_agreed", not_agreed=1, first=[f"{H}/page/said(n: 1)"]), asof=T2, world=AW)
figure("asof-now", "And now, with what was recorded since. The figure is the same.", A, "page/value", {"n": 1}, 5, said("agreed", agreed=1), world=AW)
figure("asof-inside", "A formula reads the cell as of an earlier instant and as of now: two answers, so two checks, each as of the instant "
       "its cell is read as of. The earlier one is named with it.", A, "then", {"n": 1}, 5,
       said("not_agreed", 1, 0, 1, 0, [f"{H}/page/said(n: 1)?asof={T2}"]), world=AW)
figure("way-of-the-instant", "The way is the one of this instant: as of now the figure passes page 7, not page 2.", A, "two_ways", {"n": 2}, 8,
       said("not_agreed", not_agreed=1, first=[f"{H}/page/said(n: 7)"]), world=AW)
figure("way-of-the-instant-before", "Before, it passed page 2.", A, "two_ways", {"n": 2}, 2, said("agreed", agreed=1), asof=T2, world=AW)


# What-ifs (5.9).
def cell(b, name, **args):
    ns, _, fn = f"{H}/{name}".rpartition("/")
    return {"args": {a: num(v) for a, v in args.items()}, "fn": fn, "fn_hash": h(b.functions[f"{H}/{name}"]), "ns": ns}


def over(b, *values):
    return sorted(({"cell": cell(b, name, **args), "value": v} for name, args, v in values), key=lambda o: canon.cell_id(o["cell"]))


D3 = dict(D, day=3)
figure("whatif-mended", "With the row of day 3 as the bank has it, the check agrees.", FOUR, "ledger/balance", D, 1607,
       said("not_checked", 2, 1, 0, 1), overrides=over(FOUR, ("ledger/moved", D3, num(1250))))
figure("whatif-broken", "With another row on day 1, day 1 does not agree either.", FOUR, "ledger/movement", dict(D, day=1), 90,
       said("not_agreed", not_agreed=1, first=[agrees(1)]), overrides=over(FOUR, ("ledger/moved", dict(D, day=1), num(90))))
figure("whatif-the-figure", "The checked figure itself is given: its check compares the value given.", FOUR, "ledger/balance", D, 1607,
       said("not_checked", 2, 1, 0, 1), overrides=over(FOUR, ("ledger/movement", D3, num(1250))))
figure("whatif-the-check", "A check is a cell, and can be given too.", FOUR, "ledger/movement", D3, 1200, said("explained", explained=1),
       overrides=over(FOUR, ("ledger/bank_agrees", D3, word("explained"))))

# The reader's licence, and another mesh.
figure("withheld", "The reader may not receive the check of day 3: it is not checked for him, and not named.", FOUR, "ledger/balance", D, 1557,
       said("not_checked", 1, 1, 0, 2), withheld=[agrees(3)])
BAL = f"{L}/balance(account: 1)"
FOUR.formula("above", sig("account"), "@ledger/balance(account: account) + @ledger/movement(account: account, day: 1)")
figure("elsewhere-not-known", "The balance is another mesh's cell, and what it says of its checks is not known: one not checked, never "
       "nothing.", FOUR, "above", D, 1657, said("not_checked", agreed=1, not_checked=1), elsewhere={BAL: None})
figure("elsewhere", "That mesh says it: its counts are added, and the call it names is named.", FOUR, "above", D, 1657,
       said("not_agreed", 6, 0, 2, 1, [agrees(2, 9), agrees(3, 9)]),
       elsewhere={BAL: said("not_agreed", 5, 0, 2, 1, [agrees(2, 9), agrees(3, 9)])})
figure("elsewhere-no-check", "It says that no check stands on its way: that is known, and adds nothing.", FOUR, "above", D, 1657,
       said("agreed", agreed=1), elsewhere={BAL: said("no_check")})
figure("elsewhere-unfinished", "It could not look at everything: nor could this one, and it is not agreed on.", FOUR, "above", D, 1657,
       said("not_checked", agreed=4, unfinished=True), elsewhere={BAL: said("not_checked", agreed=3, unfinished=True)})

# Which members of a list are on the way: those of its lineage entry (15.13). The marks of 1 to 4 are 7, 8, 9, 7; the links of 1
# and 2 name page 1. Cell 1 agrees, 2 does not, 3 is not checked, 4 is explained.
R.stored("mark", sig("n"), "mark").stored("to", sig("n", ret={"classes": [f"{H}/page"], "type": "string"}), "to")
for i, m in enumerate((7, 8, 9, 7)):
    R.put("mark", num(m), n=i + 1)
for i in (1, 2):
    R.put("to", word(f"{H}/page(n:1)"), n=i)
ALL_FOUR = said("not_agreed", 1, 1, 1, 1, SAID2)
for name, why, source, want, checks in [
    ("where", "The row that has the value is on the way, and does not agree.", "sum(where(@page/figure(n: *), 20))", 20,
     said("not_agreed", not_agreed=1, first=SAID2)),
    ("where-other-row", "Row 2 has another value: it is not on the way, and that it does not agree is not said.",
     "sum(where(@page/figure(n: *), 10))", 10, said("agreed", agreed=1)),
    ("where-none", "No row has the value: nothing is on the way.", "sum(where(@page/figure(n: *), 11))", 0, said("no_check")),
    ("filter", "filter reads the whole list, to give what where gives: every member is on the way.",
     "sum(filter(@page/figure(n: *), x -> x = 10))", 10, ALL_FOUR),
    ("for-each-where", "The read at the keys of a where: cells 1 and 4, and no other.",
     "sum(for_each(@page/figure(n: *), where(@mark(n: *), 7)))", 50, said("explained", 1, 1)),
    ("for-each-list", "At the keys of another list the whole slice is read, and counts.",
     "sum(for_each(@page/figure(n: *), filter(@mark(n: *), m -> m = 7)))", 50, ALL_FOUR),
    ("group", "group reads both of its lists whole.", "min(group(@page/figure(n: *), @mark(n: *), sum))", 20, ALL_FOUR),
    ("follow", "Both links name page 1. The target is read whole, and counts whole.", "sum(follow(@to(n: *), @page/figure(n: *)))", 20, ALL_FOUR),
    ("has-value", "So does has_value.", "sum(map(has_value(@to(n: *), @page/figure(n: *)), h -> if h then 1 else 0))", 2, ALL_FOUR),
    ("lookup", "A lookup without a bound reads the whole list.", "last_before(@page/figure(n: *), 1)", 10, ALL_FOUR),
    ("lookup-bound", "A bound narrows the list that is read: from 3 to 4.", "last_before(@page/figure(n: *), 4, bound: 1)", 40,
     said("not_checked", explained=1, not_checked=1)),
]:
    R.formula(f"by_{name.replace('-', '_')}", sig(), source)
    figure(f"list-{name}", why, R, f"by_{name.replace('-', '_')}", {}, want, checks)

FIG = [f"{H}/page/figure(n: {n})" for n in range(1, 5)]
R.stored("other", sig("n"), "other").put("other", num(5), n=1).put("other", num(6), n=2)
R.formula("two_functions", sig(), "sum(@page/figure(n: *)) + sum(@other(n: *))").formula("beside", sig(), "sum(@page/figure(n: *)) + @other(n: 1)")
figure("elsewhere-one-function", "Four recorded cells of one function of another mesh, whose checks are not known: one not checked, for the "
       "function.", R, "all", {}, 100, said("not_checked", not_checked=1), elsewhere={c: None for c in FIG})
figure("elsewhere-two-functions", "Two functions, of four cells and of two: two not checked.", R, "two_functions", {}, 111,
       said("not_checked", not_checked=2), elsewhere={c: None for c in FIG + [f"{H}/other(n: 1)", f"{H}/other(n: 2)"]})
figure("elsewhere-some-known", "That mesh answered for cell 1 and for cell 2, and not for the others: its answers are added, and one not "
       "checked for the function.", R, "all", {}, 100, said("not_agreed", agreed=1, not_agreed=1, not_checked=1, first=SAID2),
       elsewhere={FIG[0]: said("agreed", agreed=1), FIG[1]: said("not_agreed", not_agreed=1, first=SAID2), FIG[2]: None, FIG[3]: None})
figure("elsewhere-known-to-have-none", "The figures of this mesh keep their checks, and other is known to belong to no class with checks: it "
       "counts nothing.", R, "beside", {}, 105, said("not_agreed", 1, 1, 1, 1, SAID2), elsewhere={f"{H}/other(n: 1)": said("no_check")})

FOUR.formula("halts", sig("account"), 'if @ledger/movement(account: account, day: 3) = 1200 then stop("Closed") else 1')
figure("no-figure", "A figure that stops has no value, and so no checks.", FOUR, "halts", D, None, None, "E_FORMULA_STOP")

# ---- the envelope (5.5, 5.6, 5.7, 5.9) --------------------------------------------------------------------------------------------
ASKED = {"checks": True}
FIRST = "rates.example.org/pair/bank_agrees(day: 1)"
OK = {"outcome": "ok", "receipt": gv.R_FX, "trust": "primary"}
STALE = dict(OK, outcome="stale", age_seconds=60)
SOME = said("not_agreed", 2152, 5, 3, 40, [FIRST])
WHATIF = dict(g60.whatif_request(g60.CONVERT_CELL, g60.OV_TWO), **ASKED)


def envelope(name, description, env, error=None, status=200, request=None, **out):
    add(("invalid/envelope-checks-" if error else "envelope/checks-") + name, "envelope", description, error, input=json.dumps(env),
        status=status, keys=gv.ALL_KEYS, request=request or dict(gv.FX_REQUEST, **ASKED), **out)


envelope("ok", "Beside a receipt, when the request asked: the status, the four counts and the first that do not agree.", dict(OK, checks=SOME))
envelope("stale", "Beside a stale receipt.", dict(STALE, checks=SOME))
envelope("scenario", "Beside a scenario, not in it.", dict(g60.scenario(g60.CONVERT_CELL, "120", g60.OV_TWO), checks=SOME), request=WHATIF)
envelope("no-check", "No check on the way.", dict(OK, checks=said("no_check")))
envelope("unfinished", "Not everything was looked at: at best not checked, though the ones that were agree.",
         dict(OK, checks=said("not_checked", agreed=100, unfinished=True)))
envelope("unfinished-nothing", "Nothing was looked at.", dict(OK, checks=said("not_checked", unfinished=True)))
envelope("unfinished-not-agreed", "One that does not agree is enough for the worst.", dict(OK, checks=said("not_agreed", 1, 0, 1, 0, [FIRST], True)))
envelope("not-said", "Asked, and the mesh says nothing: well formed. It is not known, which is not no_check.", OK)
envelope("job", "The answer of a job whose request asked.", dict(OK, checks=SOME), request=dict(gv.JOB_REQUEST, **ASKED))
envelope("pending", "The pending answer echoes that the request asked.",
         gv.pending(request=dict(gv.FX_REQUEST, **ASKED)), status=202)
envelope("pending-not-echoed", "A pending answer that does not echo it: the job will not say.", gv.pending(), status=202)
envelope("slice", "In a page each member has its own, or none.",
         gv.slice_page([dict(gv.M(gv.R_CHF), checks=said("agreed", agreed=1)), gv.M(gv.R_GBP)]), request=dict(gv.SLICE_REQUEST, **ASKED))

envelope("not-asked", "Only when the request asked.", dict(OK, checks=SOME), "E_ENVELOPE", request=gv.FX_REQUEST)
envelope("pending-not-asked", "Nor echoed.", gv.pending(request=dict(gv.FX_REQUEST, **ASKED)), "E_ENVELOPE", status=202,
         request=gv.FX_REQUEST)
envelope("pending-false", "The echo is true, or absent.", gv.pending(request=dict(gv.FX_REQUEST, checks=False)), "E_ENVELOPE", status=202)
envelope("slice-not-asked", "Nor in a member.", gv.slice_page([dict(gv.M(gv.R_CHF), checks=said("agreed", agreed=1))]), "E_ENVELOPE",
         request=gv.SLICE_REQUEST)
envelope("slice-page", "A page has none of its own.", gv.slice_page([gv.M(gv.R_CHF)], checks=said("agreed", agreed=1)), "E_ENVELOPE",
         request=dict(gv.SLICE_REQUEST, **ASKED))
envelope("not-covered", "Only beside a value.", {"checks": said("no_check"), "outcome": "not_covered"}, "E_ENVELOPE", status=404)
envelope("in-the-scenario", "Not a member of the scenario.", g60.scenario(g60.CONVERT_CELL, "120", g60.OV_TWO, checks=SOME), "E_ENVELOPE",
         request=WHATIF)
for name, why, value in [
    ("a-word", "An object.", "agreed"),
    ("no-status", "The status is always there.", {k: v for k, v in SOME.items() if k != "status"}),
    ("no-count", "All four counts are.", {k: v for k, v in SOME.items() if k != "explained"}),
    ("other-member", "And no other member.", dict(SOME, word="agreed")),
    ("other-status", "A word of the list.", dict(SOME, status="not agreed")),
    ("better-status", "The status is the worst word that occurs.", dict(SOME, status="agreed")),
    ("no-check-with-counts", "no_check has only zeros.", said("no_check", agreed=1)),
    ("agreed-of-none", "And only zeros are no_check.", said("agreed")),
    ("unfinished-agreed", "Unfinished is never agreed.", said("agreed", agreed=5, unfinished=True)),
    ("unfinished-no-check", "Nor without a check.", said("no_check", unfinished=True)),
    ("unfinished-false", "true, or absent.", dict(said("agreed", agreed=1), unfinished=False)),
    ("first-missing", "What does not agree is named.", said("not_agreed", not_agreed=1)),
    ("first-of-none", "And nothing is named when all agree.", said("agreed", agreed=1, first=[FIRST])),
    ("first-empty", "Never an empty list.", dict(said("not_agreed", not_agreed=1), first_not_agreed=[])),
    ("first-more-than-count", "No more calls than do not agree.", said("not_agreed", not_agreed=1, first=["a.example/f(k: 1)", "a.example/f(k: 2)"])),
    ("first-eleven", "At most ten.", said("not_agreed", not_agreed=20, first=[f"a.example/f(k: {n})" for n in range(10, 21)])),
    ("first-order", "In ascending order.", said("not_agreed", not_agreed=2, first=["a.example/f(k: 2)", "a.example/f(k: 1)"])),
    ("first-twice", "Each once.", said("not_agreed", not_agreed=2, first=["a.example/f(k: 1)", "a.example/f(k: 1)"])),
    ("count-negative", "The counts are integers of 5.5.", dict(SOME, agreed=-1)),
    ("count-fraction", "Written without a fraction.", dict(SOME, agreed=1.0)),
    ("count-text", "Not as text.", dict(SOME, agreed="1")),
]:
    envelope(name, why, dict(OK, checks=value), "E_ENVELOPE")

# A batch: each item answers its own request.
ITEM = {"envelope": dict(OK, checks=SOME), "status": 200}
add("batch/checks-one-asked", "batch", "Two requests of one cell, and the first asked: an item that was not asked and says it fails in its place.",
    input=json.dumps([ITEM, {"envelope": OK, "status": 200}, ITEM]), status=200, keys=gv.ALL_KEYS,
    requests=[dict(gv.FX_REQUEST, **ASKED), gv.FX_REQUEST, gv.FX_REQUEST])
if [r.get("error", r.get("outcome")) for r in VECTORS[-1]["results"]] != ["ok", "ok", "E_ENVELOPE"]:
    raise SystemExit(VECTORS[-1]["results"])

# Several cells under one set of overrides: the request asks for all.
CELLS = [{"cell_id": canon.cell_id(c), "request": t} for t, c in (
    ('calc.example.net/convert(amount: 100, base: "EUR", quote: "USD", date: 2024-03-15)', g60.CONVERT_CELL),
    ('rates.example.org/fx_rate(base: "EUR", quote: "USD", date: 2024-03-15)', g60.FX_CELL))]
ITEMS = [{"envelope": dict(g60.scenario(c, v, g60.OV_TWO), checks=k), "request": a["request"], "status": 200}
         for a, c, v, k in zip(CELLS, (g60.CONVERT_CELL, g60.FX_CELL), ("120", "1.2"), (SOME, said("no_check")))]
for name, why, more, want in (("asked", "checks in the request holds for every cell of it.", ASKED, ["scenario", "scenario"]),
                              ("not-asked", "Not asked: each item that says it fails in its place.", {}, ["E_ENVELOPE", "E_ENVELOPE"])):
    add(f"whatif-cells/checks-{name}", "whatif-cells", why, input=json.dumps(ITEMS), status=200, keys=gv.ALL_KEYS, cells=CELLS,
        overrides=g60.OV_TWO, asof=gv.ASOF, **more)
    if [r.get("error", r.get("outcome")) for r in VECTORS[-1]["results"]] != want:
        raise SystemExit(VECTORS[-1]["results"])


def main():
    for vec in VECTORS:
        path = OUT / f"{vec['id']}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(vec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
