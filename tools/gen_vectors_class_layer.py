#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Vectors of the class layer (provisional; SPEC.md 7, 15.13, 16.1 to 16.3), by the reference tools.

The outputs (ASTs, bodies, hashes, lineages, fuel) are what tools/formula.py, tools/canon.py and tools/subclass.py
give. Every figure and every code is also stated here by hand, from the text, and the build fails when the two differ.

    python3 tools/gen_vectors_class_layer.py         # write vectors/{subclass,formula,formula-eval,class,describe,receipt,envelope,whatif-cells,invalid}/*layer-*
    python3 -c "import gen_vectors_class_layer"       # (from tools/) build them in memory: VECTORS

A kind of its own, `subclass`: `input` is a class as its author writes it (16.1; a method is a function hash or
{"formula", "signature"}, optionally with "applies_from"), `name` its name, `env` what the definer knows; `methods` are the functions define makes,
`from_parent` the parent's method of each it did not write (16.3, 16.8), `flattened` and `class_hash` as in a `class` vector.
"""

import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))
import canon  # noqa: E402
import formula as F  # noqa: E402
import subclass  # noqa: E402

OUT = HERE.parent / "vectors"
VECTORS = []
H = "books.example.org"
T0, TX, AS = "2026-01-01T00:00:00.000000Z", "2026-02-01T00:00:00.000000Z", "2026-06-01T00:00:00.000000Z"
ONE = {"type": "number", "unit": "1"}
COUNT = {"type": "number", "unit": "count"}
S, N, D = {"type": "string", "valid": False}, dict(ONE, valid=False), {"type": "date", "valid": False}
VIEW = dict(D, view=True)
SK = {"key_normalisation": "none", "type": "string"}
STEWARD = {"namespace": H, "process": f"https://{H}/classes/change"}
h = canon.function_hash


def of(*classes):
    return {"type": "string", "classes": [f"{H}/{c}" for c in classes], "valid": False}


def back(*classes):
    return {"type": "string", "classes": [f"{H}/{c}" for c in classes]}


def sig(args, ret=ONE):
    return {"args": dict(args), "order": [a for a, _ in args], "returns": ret}


def text(v):
    return {"type": "string", "value": v}


def day(v):
    return {"type": "date", "value": v}


def num(v):
    return {"type": "number", "value": v}


class Books:
    """Functions, classes and recorded values, by short names (all under one host)."""

    def __init__(self):
        self.fn, self.cl, self.rc = {}, {}, []

    def full(self, source):
        """@name in a source is a name of this host (a@<hash> is a pin)."""
        return re.sub(r"(?<![a-z0-9_])@", f"{H}/", source)

    def stored(self, name, args, ret=ONE):
        self.fn[f"{H}/{name}"] = {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": sig(args, ret)}
        return self

    def env(self, name, s, **more):
        return dict({"name": f"{H}/{name}", "signature": s, "functions": self.fn, "classes": self.cl, "aliases": {}}, **more)

    def formula(self, name, source, args, ret=ONE, **more):
        self.fn[f"{H}/{name}"] = F.define(f"{H}/{name}", sig(args, ret), self.full(source),
                                          self.env(name, sig(args, ret), **more))
        return self

    def cls(self, name, keys, methods, **more):
        self.cl[f"{H}/{name}"] = canon.define_class(f"{H}/{name}", self.source(name, keys, methods, **more), {
            "functions": list(self.fn.values()), "classes": list(self.cl.values())})
        return self

    def source(self, name, keys, methods, **more):
        ms = {m: h(self.fn[f"{H}/{name}/{m}"]) for m in methods}
        return dict({"keys": dict(keys), "methods": ms, "order": [k for k, _ in keys], "steward": STEWARD}, **more)

    def put(self, name, value, **args):
        d = self.fn[f"{H}/{name}"]
        self.rc.append(F.stored_receipt(d, f"{H}/{name}", args, value, TX))
        return self

    def world(self, extra=()):
        fns = {n: {"bound": T0, "descriptor": d} for n, d in list(self.fn.items()) + list(extra)}
        return {"classes": {n: {"bound": T0, "descriptor": d} for n, d in self.cl.items()}, "functions": fns,
                "receipts": self.rc}


def add(id_, kind, description, error=None, **fields):
    vec = {"id": id_, "kind": kind, "description": "class-layer: " + description, "valid": error is None}
    vec.update(fields)
    if error is not None:
        vec["error"] = error
    vec = canon.copy_json(vec)
    got = canon.run_vector(vec)
    if error is not None and got.get("error") != error:
        raise SystemExit(f"{id_}: expected {error}, the reference gives {got.get('detail', got)}")
    if error is None:
        if "error" in got:
            raise SystemExit(f"{id_}: {got['detail']}")
        for k in ("ast", "ast_sha256", "body", "inputs", "returns", "asof_dependent", "lineage", "tx", "receipt_asof",
                  "fuel_used", "receipt_hash", "flattened", "class_hash", "methods", "from_parent", "value",
                  "canonical", "sha256", "sig", "level"):
            if k in got and k not in vec:
                vec[k] = got[k]
        bad = canon.check_vector(vec)
        if bad:
            raise SystemExit(f"{id_}: {bad}")
    VECTORS.append(vec)
    return vec


def body(name, description, b, source, args=(), ret=ONE, error=None, prints=None, method_of=None):
    """A `formula` vector; `prints` is the body, stated by hand."""
    more = {} if method_of is None else {"method_of": f"{H}/{method_of}"}
    ret = COUNT if ret is ONE and source.startswith("count(") else ret
    env = b.env(f"{method_of}/q" if method_of else "q", sig(list(args), ret), **more)
    group = "invalid/formula-layer-" if error else "formula/layer-"
    fields = {} if prints is None else {"body": b.full(prints) + "\n"}
    add(group + name, "formula", description, error, input=b.full(source), env=env, **fields)


def value(name, description, b, source, want, args=(), given=None, ret=ONE, error=None, method_of=None):
    """A `formula-eval` vector of a formula over the books; `want` is the value, stated by hand."""
    q = f"{method_of}/q" if method_of else "q"
    more = {} if method_of is None else {"method_of": f"{H}/{method_of}"}
    ret = COUNT if ret is ONE and source.startswith("count(") else ret
    s = sig(list(args), ret)
    d = F.define(f"{H}/{q}", s, b.full(source), b.env(q, s, **more))
    cell(name, description, b, q, want, given or {}, error, [(f"{H}/{q}", d)])


def cell(name, description, b, fn, want, args, error=None, extra=()):
    fields = {} if error else {"value": want}
    add(("invalid/formula-eval-layer-" if error else "formula-eval/layer-") + name, "formula-eval", description, error,
        world=b.world(extra), cell={"fn": f"{H}/{fn}", "args": args}, asof=AS, **fields)


# ---------------------------------------------------------------------------
# 16.3: an override reaches the parent's formulas; super; reserved names; circles; a final parent.

def define(name, description, b, cls, methods, parent="p", error=None, bodies=None, rebuilt=None, keys=(),
           from_day=None, **more):
    """A `subclass` vector. `methods`: a hash, or (source, args, returns); `from_day`: the day one applies from. `bodies` and `rebuilt` are stated by hand."""
    ms = {m: v if isinstance(v, str) else {"formula": b.full(v[0]), "signature": sig(v[1], *v[2:])}
          for m, v in methods.items()}
    for m, d in (from_day or {}).items():
        ms[m]["applies_from"] = d
    source = dict({"keys": dict(keys), "methods": ms, "order": [k for k, _ in keys], "steward": STEWARD,
                   "parent": canon.class_hash(b.cl[f"{H}/{parent}"])}, **more)
    env = {"aliases": {}, "classes": b.cl, "functions": b.fn, "descriptors": getattr(b, "loose", [])}
    group = "invalid/subclass-layer-" if error else "subclass/layer-"
    fields = {} if error else {"from_parent": {m: f"{H}/{x}" for m, x in rebuilt.items()}}
    vec = add(group + name, "subclass", description, error, name=f"{H}/{cls}", input=json.dumps(source, indent=2),
              env=env, **fields)
    if error is None:
        got = {m: d["body"] for m, d in vec["methods"].items()}
        want = {m: b.full(x) + "\n" for m, x in bodies.items()}
        if got != want:
            raise SystemExit(f"{vec['id']}: the bodies are {json.dumps(got, indent=1)}")
        # The class as bound: its methods under its name, for the evaluations and for a subclass of it.
        made = subclass.define_subclass(f"{H}/{cls}", source, env)
        b.cl[f"{H}/{cls}"] = made["flattened"]
        for m, d in made["methods"].items():
            b.fn[f"{H}/{cls}/{m}"] = d
    return b


X = [("x", S)]


def parent(final=None):
    """P: b recorded; a = b * 2; c = a + 1; d reads another object; e reads nothing of its own that changes."""
    b = Books().stored("p/b", X).stored("p/n", X)
    b.formula("p/a", "@p/b(x: x) * 2", X).formula("p/c", "@p/a(x: x) + 1", X)
    b.formula("p/d", '@p/b(x: "k") + @p/b(x: x)', X).formula("p/e", "@p/n(x: x) + 5", X)
    b.cls("p", [("x", SK)], ["a", "b", "c", "d", "e", "n"], **(final or {}))
    return b.put("p/b", num("10"), x=text("k")).put("p/n", num("1"), x=text("k"))


OVER_B = {"b": ("super.b() + 1000", X)}
K = {"x": text("k")}
b = define("override-reaches", "S overrides b. a reads b, c reads a: both are defined again as S's own, in turn; d is too, with "
           "its read of its own object replaced and the read of another object left; e and n stay inherited.",
           parent(), "s", OVER_B,
           bodies={"b": f"@p/b@{h(parent().fn[H + '/p/b'])}(x: x) + 1000", "a": "@s/b(x: x) * 2", "c": "@s/a(x: x) + 1",
                   "d": '@p/b(x: "k") + @s/b(x: x)'},
           rebuilt={"a": "p/a", "c": "p/c", "d": "p/d"})
cell("override-reaches", "S/c is ((10 + 1000) * 2) + 1.", b, "s/c", num("2021"), K)
cell("override-parent-unchanged", "P/c of the same object still answers from P's own b: 10 * 2 + 1.", b, "p/c", num("21"), K)
cell("override-other-object", "S/d reads P/b for the object written out, and S/b for its own: 10 + 1010.", b, "s/d",
     num("1020"), K)
b = define("super-follows", "super.a() reads a method that S's override of b reaches: it is S/super_a, a's body as S sees it.",
           parent(), "s", dict(OVER_B, a=("super.a() + 1", X)),
           bodies={"b": f"@p/b@{h(parent().fn[H + '/p/b'])}(x: x) + 1000", "a": "@s/super_a(x: x) + 1",
                   "super_a": "@s/b(x: x) * 2", "c": "@s/a(x: x) + 1", "d": '@p/b(x: "k") + @s/b(x: x)'},
           rebuilt={"super_a": "p/a", "c": "p/c", "d": "p/d"})
cell("super-follows", "S/a is (10 + 1000) * 2 + 1.", b, "s/a", num("2021"), K)
define("super-three-levels", "T under S under P, both with super.a(): T has super_a, S's a as T sees it, and super_super_a, P's a "
       "as T sees it. S's super_a is not inherited.", b, "t", {"b": ("super.b() + 5", X)}, parent="s",
       bodies={"b": f"@s/b@{h(b.fn[H + '/s/b'])}(x: x) + 5", "a": "@t/super_super_a(x: x) + 1", "c": "@t/a(x: x) + 1",
               "super_super_a": "@t/b(x: x) * 2", "d": '@p/b(x: "k") + @t/b(x: x)'},
       rebuilt={"a": "s/a", "c": "s/c", "super_super_a": "p/a", "d": "s/d"})
P_A = h(parent().fn[f"{H}/p/a"])
b = define("super-static", "S overrides a alone: what a reads, S leaves as it is, so super.a() is the parent's cell, by its hash.",
           parent(), "s", {"a": ("super.a() + 1", X)},
           bodies={"a": f"@p/a@{P_A}(x: x) + 1", "c": "@s/a(x: x) + 1"}, rebuilt={"c": "p/c"})
cell("super-static", "S/c is (10 * 2 + 1) + 1.", b, "s/c", num("22"), K)
define("same-text", "S writes a with exactly the text the rebuild gives: the same function, so from_parent names it too (16.8).",
       parent(), "s", dict(OVER_B, a=("this.b() * 2", X)),
       bodies={"b": f"@p/b@{h(parent().fn[H + '/p/b'])}(x: x) + 1000", "a": "@s/b(x: x) * 2", "c": "@s/a(x: x) + 1",
               "d": '@p/b(x: "k") + @s/b(x: x)'}, rebuilt={"a": "p/a", "c": "p/c", "d": "p/d"})
define("same-as-parent", "S writes a as the parent has it: the parent's function, so a is inherited and nothing is rebuilt.",
       parent(), "s", {"a": ("@p/b(x: x) * 2", X)}, bodies={}, rebuilt={})
define("reserved-name", "A method name beginning with super_ is reserved.", parent(), "s", {"super_a": ("1", X)},
       error="E_CLASS_MEMBER")
define("circle", "b reads a, and a, rebuilt, reads S/b.", parent(), "s", {"b": ("this.a() + 1", X)}, error="E_CLASS_METHOD")
OPEN = {"final": True, "open": ["b"]}
define("final-reads-overridden", "The final parent opens b and not a, which reads it.", parent(OPEN), "s", OVER_B,
       error="E_CLASS_FINAL")
define("final-opens-both", "The final parent opens b and all that reads it.",
       parent({"final": True, "open": ["a", "b", "c", "d"]}), "s", OVER_B,
       bodies={"b": f"@p/b@{h(parent().fn[H + '/p/b'])}(x: x) + 1000", "a": "@s/b(x: x) * 2", "c": "@s/a(x: x) + 1",
               "d": '@p/b(x: "k") + @s/b(x: x)'}, rebuilt={"a": "p/a", "c": "p/c", "d": "p/d"})


# 16.3, methods that read themselves, rebuilt and under super: the example of the text, in figures.
AD = [("account", S), ("day", D)]
MOVES = ("100", "50", "-20", "30", "40")


def accounts():
    b = Books().stored("p/moves", AD)
    b.formula("p/balance", "if day <= 2026-01-01 then @p/moves(account: account, day: day) else "
              "@p/balance(account: account, day: day - 1 d) + @p/moves(account: account, day: day)", AD)
    b.cls("p", [("account", SK)], ["balance", "moves"])
    for i, v in enumerate(MOVES, 1):
        b.put("p/moves", num(v), account=text("k"), day=day(f"2026-01-0{i}"))
    return b


def balance_of(c, moves):
    return (f"if day <= 2026-01-01 then @{moves}/moves(account: account, day: day) else "
            f"@{c}(account: account, day: day - 1 d) + @{moves}/moves(account: account, day: day)")


def days(name, b, fn, figures, first=1):
    """One vector for each day's figure, from the day `first`."""
    for i, v in enumerate(figures, first):
        cell(f"{name}-{i}", f"{fn} on {i} January is {v}.", b, fn, num(str(v)),
             {"account": text("k"), "day": day(f"2026-01-0{i}")})


PM, PB = h(accounts().fn[f"{H}/p/moves"]), h(accounts().fn[f"{H}/p/balance"])
TEN = {"balance": ("super.balance(day) + 10", AD)}
b = define("super-reads-itself", "The parent's balance reads itself at the day before; S/super_balance reads S/balance there, as in "
           "C++. A circle of methods whose argument changes.", accounts(), "s", TEN,
           bodies={"balance": "@s/super_balance(account: account, day: day) + 10",
                   "super_balance": balance_of("s/balance", "p")}, rebuilt={"super_balance": "p/balance"})
days("super-reads-itself-p", b, "p/balance", (100, 150, 130, 160, 200))
days("super-reads-itself-super", b, "s/super_balance", (100, 160, 150, 190, 240))
days("super-reads-itself-s", b, "s/balance", (110, 170, 160, 200, 250))


def receipt(name, description, b, fn, d, want, inputs, value=None, error=None):
    """A `receipt` vector: the receipt of fn on the day d, whose figure is `want`, with all that step 7 of 10.1 asks for.
    `inputs` are the cells it cites, by name and value, stated by hand. `value`: signed again with that value instead."""
    w = F.world_of(b.world())
    r = w.get(f"{H}/{fn}", {"account": text("k"), "day": day(d)}, AS).receipt
    cited = [json.loads(w.receipts[i]) for i in r["inputs"]]
    if r["value"] != want or sorted((f"{c['cell']['ns']}/{c['cell']['fn']}", c["value"]) for c in cited) != sorted(
            (f"{H}/{n}", v) for n, v in inputs):
        raise SystemExit(f"{name}: {r['value']}, from {[(c['cell']['fn'], c['value']) for c in cited]}")
    recompute = {"descriptor": b.fn[f"{H}/{fn}"], "inputs": {i: w.receipts[i] for i in r["inputs"]}, "value": num(want)}
    if value is not None:
        r = canon.sign_receipt({k: v for k, v in dict(r, value=value).items() if k != "sig"}, F.host_seed(F.ENGINE_HOST))
    add(("invalid/receipt-layer-" if error else "receipt/layer-") + name, "receipt", description, error,
        input=json.dumps(r, indent=2), keys=F.key_env([H]), recompute=recompute,
        **({} if error else {"level": "recomputed"}))


receipt("super-computed", "S/balance on 5 January, 250, whose body calls super: it cites S/super_balance, by its receipt.", b,
        "s/balance", "2026-01-05", "250", [("s/super_balance", "240")])
receipt("super-copy-computed", "S/super_balance on 5 January, 240, the parent's text as S sees it: it cites S/balance of the day "
        "before and the parent's recorded move.", b, "s/super_balance", "2026-01-05", "240",
        [("s/balance", "200"), ("p/moves", "40")])
receipt("super-value-mismatch", "The receipt of S/balance on 5 January signed again with 260: its inputs give 250.", b,
        "s/balance", "2026-01-05", "250", [("s/super_balance", "240")], value="260", error="E_VALUE_MISMATCH")
b = define("super-reads-itself-three-levels", "T under S under P, each with super.balance: every step adds 10 and 1.", b, "t",
           {"balance": ("super.balance(day) + 1", AD)}, parent="s",
           bodies={"balance": "@t/super_balance(account: account, day: day) + 1",
                   "super_balance": "@t/super_super_balance(account: account, day: day) + 10",
                   "super_super_balance": balance_of("t/balance", "p")},
           rebuilt={"super_balance": "s/balance", "super_super_balance": "p/balance"})
days("super-reads-itself-three-levels", b, "t/balance", (255,), 5)
b = define("super-reads-itself-and-more", "moves is overridden too: 200, 150, 80, 130, 140, and 10 at every step.", accounts(), "s",
           dict(TEN, moves=("super.moves(day) + 100", AD)),
           bodies={"moves": f"@p/moves@{PM}(account: account, day: day) + 100",
                   "balance": "@s/super_balance(account: account, day: day) + 10",
                   "super_balance": balance_of("s/balance", "s")}, rebuilt={"super_balance": "p/balance"})
days("super-reads-itself-and-more", b, "s/balance", (750,), 5)
b = define("super-at-another-day", "super.balance of the day before: S/super_balance at that day.", accounts(), "s",
           dict(TEN, before=("super.balance(day - 1 d)", AD)),
           bodies={"before": "@s/super_balance(account: account, day: day - 1 d)",
                   "balance": "@s/super_balance(account: account, day: day) + 10",
                   "super_balance": balance_of("s/balance", "p")}, rebuilt={"super_balance": "p/balance"})
days("super-at-another-day", b, "s/before", (190,), 5)
b = define("super-in-a-new-method", "S leaves balance as it is: super.balance is the parent's cell, by its hash.", accounts(), "s",
           {"next": ("super.balance(day) + 1", AD)}, bodies={"next": f"@p/balance@{PB}(account: account, day: day) + 1"},
           rebuilt={})
days("super-in-a-new-method", b, "s/next", (201,), 5)
b = accounts()
b.stored("p/part", AD).formula("p/total", "@p/part(account: account, day: day)", AD)
b.formula("p/part", "if day <= 2026-01-01 then @p/moves(account: account, day: day) else @p/total(account: account, day: day - 1 d)", AD)
b.cls("p", [("account", SK)], ["moves", "part", "total"])
b = define("super-comes-back", "total reads part, and part reads total at the day before: both follow S.", b, "s",
           {"total": ("super.total(day) + 1", AD)},
           bodies={"total": "@s/super_total(account: account, day: day) + 1", "super_total": "@s/part(account: account, day: day)",
                   "part": "if day <= 2026-01-01 then @p/moves(account: account, day: day) else "
                           "@s/total(account: account, day: day - 1 d)"},
           rebuilt={"super_total": "p/total", "part": "p/part"})
days("super-comes-back", b, "s/total", (101, 102, 103))
b = define("rebuilt-reads-itself", "moves is overridden: balance, rebuilt, reads itself as S/balance.", accounts(), "s",
           {"moves": ("super.moves(day) + 100", AD)},
           bodies={"moves": f"@p/moves@{PM}(account: account, day: day) + 100", "balance": balance_of("s/balance", "s")},
           rebuilt={"balance": "p/balance"})
days("rebuilt-reads-itself", b, "s/balance", (200, 350, 430, 560, 700))
b = define("circle-that-changes", "up reads down a day later, and down reads up a day earlier: accepted, since the day changes.",
           accounts(), "s", {"up": ("this.down(day + 1 d)", AD), "down": ("this.up(day - 1 d)", AD)},
           bodies={"up": "@s/down(account: account, day: day + 1 d)", "down": "@s/up(account: account, day: day - 1 d)"},
           rebuilt={})
cell("circle-that-changes", "It comes back to the same cell: a cycle, found when it is evaluated.", b, "s/up", None,
     {"account": text("k"), "day": day("2026-01-03")}, error="E_FORMULA_CYCLE")

# 16.3, an override that applies from a day.
VD = [("account", S), ("day", VIEW)]


def dated():
    """accounts(), with `day` marked view."""
    b = Books().stored("p/moves", VD)
    b.formula("p/balance", "if day <= 2026-01-01 then @p/moves(account: account, day: day) else "
              "@p/balance(account: account, day: day - 1 d) + @p/moves(account: account, day: day)", VD)
    b.formula("p/late", "@p/balance(account: account, day: day - 3 d)", VD)
    b.cls("p", [("account", SK)], ["balance", "late", "moves"])
    for i, v in enumerate(MOVES, 1):
        b.put("p/moves", num(v), account=text("k"), day=day(f"2026-01-0{i}"))
    return b


OWN = {"balance": ("super.balance(day) + 10", VD)}
b = define("applies-from", "S's balance applies from 3 January: before it, the parent's as S sees it. One comparison, in S's own "
           "balance; those that read it need none.", dated(), "s", OWN, from_day={"balance": "2026-01-03"},
           bodies={"balance": "if day < 2026-01-03 then @s/super_balance(account: account, day: day) else "
                              "@s/super_balance(account: account, day: day) + 10",
                   "super_balance": balance_of("s/balance", "p"), "late": "@s/balance(account: account, day: day - 3 d)"},
           rebuilt={"super_balance": "p/balance", "late": "p/late"})
days("applies-from", b, "s/balance", (100, 150, 140, 180, 230))
days("applies-from-another-day", b, "s/late", (100, 150), 4)
b = define("applies-from-two-levels", "T's balance applies from 5 January, over S's from the 3rd.", b, "t",
           {"balance": ("super.balance(day) + 1", VD)}, parent="s", from_day={"balance": "2026-01-05"},
           bodies={"balance": "if day < 2026-01-05 then @t/super_balance(account: account, day: day) else "
                              "@t/super_balance(account: account, day: day) + 1",
                   "super_balance": "if day < 2026-01-03 then @t/super_super_balance(account: account, day: day) else "
                                    "@t/super_super_balance(account: account, day: day) + 10",
                   "super_super_balance": balance_of("t/balance", "p"),
                   "late": "@t/balance(account: account, day: day - 3 d)"},
           rebuilt={"super_balance": "s/balance", "super_super_balance": "p/balance", "late": "s/late"})
days("applies-from-two-levels", b, "t/balance", (180, 231), 4)
b = define("applies-from-recorded", "An override of a recorded method: the parent's record before the day.", dated(), "s",
           {"moves": ("0", VD)}, from_day={"moves": "2026-01-04"},
           bodies={"moves": f"if day < 2026-01-04 then @p/moves@{h(dated().fn[H + '/p/moves'])}(account: account, day: day) else 0",
                   "balance": balance_of("s/balance", "s"), "late": "@s/balance(account: account, day: day - 3 d)"},
           rebuilt={"balance": "p/balance", "late": "p/late"})
days("applies-from-recorded", b, "s/balance", (130,), 5)
define("applies-from-no-marked-argument", "The day is compared with an argument marked view, and there is none.", accounts(), "s",
       TEN, from_day={"balance": "2026-01-03"}, error="E_CLASS_METHOD")
define("applies-from-not-a-day", "The argument is a date, and 2026-01 is none.", dated(), "s", OWN, from_day={"balance": "2026-01"},
       error="E_CLASS_METHOD")
define("applies-from-no-parent-method", "A method the parent does not have applies from no day.", dated(), "s",
       {"next": ("1", VD)}, from_day={"next": "2026-01-03"}, error="E_FORMULA_METHOD")

# ---------------------------------------------------------------------------
# 7: the view mark.

b = Books().formula("total", "if as_at > 2026-01-01 then 1 else 0", [("as_at", VIEW)])
b.formula("total_or", "if as_at > 2026-01-01 then 1 else 0", [("as_at", dict(VIEW, default="2026-01-01"))])
body("view-fill", "A read that leaves out a marked argument takes the enclosing function's own.", b, "@total() + 1",
     [("as_at", VIEW)], prints="@total(as_at: as_at) + 1")
body("view-written-stands", "An argument written out stands.", b, "@total(as_at: 2026-03-01) + 1", [("as_at", VIEW)],
     prints="@total(as_at: 2026-03-01) + 1")
body("view-before-default", "The fill comes before a default.", b, "@total_or() + 1", [("as_at", VIEW)],
     prints="@total_or(as_at: as_at) + 1")
body("view-default", "With no marked argument of its own, the default.", b, "@total_or() + 1",
     prints="@total_or(as_at: 2026-01-01) + 1")
body("view-not-marked", "The enclosing function's argument is not marked.", b, "@total() + 1", [("as_at", D)],
     error="E_FORMULA_ARG_MISSING")
body("view-other-type", "The enclosing function's argument has another type.", b, "@total() + 1",
     [("as_at", dict(S, view=True))], error="E_FORMULA_ARG_MISSING")
add("invalid/function-layer-view-false", "function", "The only value of view is true.", "E_SCHEMA", input=json.dumps(
    {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": sig([("as_at", dict(D, view=False))])}))

# ---------------------------------------------------------------------------
# 15.13: joins that can never match, links followed, groups, objects as values, links in a row.


def books():
    b = Books()
    b.stored("customer/name", [("id", S)], "string").stored("customer/region", [("id", S)], back("region"))
    b.stored("region/label", [("code", S)], "string")
    b.cls("region", [("code", SK)], ["label"])
    b.formula("customer/reach", "this.region().label()", [("id", S)], "string", method_of=f"{H}/customer",
              classes=dict(b.cl, **{f"{H}/customer": {"keys": {"id": SK}, "order": ["id"], "steward": STEWARD, "methods": {
                  m: h(b.fn[f"{H}/customer/{m}"]) for m in ("name", "region")}}}))
    b.cls("customer", [("id", SK)], ["name", "reach", "region"])
    b.stored("invoice/net", [("no", S)]).stored("invoice/customer", [("no", S)], back("customer"))
    b.stored("invoice/doc", [("no", S)], "string").stored("doc_date", [("doc", S)], "date").stored("paid", [("no", S)])
    b.formula("invoice/gross", "@invoice/net(no: no) * 2", [("no", S)])
    b.cls("invoice", [("no", SK)], ["customer", "doc", "gross", "net"], extent={"objects_from": ["net"]})
    b.stored("by_customer", [("no", of("invoice"))]).stored("fee", [("no", S)])
    for no, net, cust, doc in (("i1", "100", "c1", "d1"), ("i2", "200", "c2", "d2"), ("i3", "300", "c1", "d2")):
        b.put("invoice/net", num(net), no=text(no)).put("invoice/doc", text(doc), no=text(no))
        b.put("invoice/customer", text(f'{H}/customer(id:"{cust}")'), no=text(no))
    b.put("doc_date", day("2026-01-15"), doc=text("d1")).put("doc_date", day("2026-02-15"), doc=text("d2"))
    b.put("paid", num("100"), no=text("i1"))
    for c, name, region in (("c1", "Ada", "n"), ("c2", "Bo", "s")):
        b.put("customer/name", text(name), id=text(c)).put("customer/region", text(f'{H}/region(code:"{region}")'), id=text(c))
    return b.put("region/label", text("north"), code=text("n")).put("region/label", text("south"), code=text("s"))


b = books()
body("join-object-and-plain", "no holds an invoice on one side and a plain string on the other: they can never be equal.", b,
     "sum(@by_customer(no: *) * @fee(no: *))", error="E_FORMULA_JOIN")
body("join-plain", "Two plain keys of one name join.", b, "sum(@invoice/net(no: *) * @fee(no: *))",
     prints="sum(@invoice/net(no: *) * @fee(no: *))")
value("follow-object", "The name of each invoice's customer, by its recorded link.", b,
      "count(filter(follow(@invoice/customer(no: *), @customer/name(id: *)), n -> n = \"Ada\"))", num("2"))
value("follow-plain", "The net of the invoices whose document, a plain string that is the target's one open key, is dated in January.", b,
      "sum(for_each(@invoice/net(no: *), filter(follow(@invoice/doc(no: *), @doc_date(doc: *)), d -> d <= 2026-01-31)))",
      num("100"))
value("follow-absent", "A target with no value for a link that is recorded is absent.", b,
      "count(follow(@invoice/doc(no: *), @fee(no: *)))", None, error="E_FORMULA_ABSENT")
body("follow-computed-target", "The target is a stored function.", b, "count(follow(@invoice/doc(no: *), @invoice/gross(no: *)))",
     error="E_FORMULA_UNBOUNDED")
body("follow-not-a-read", "The target is a read.", b, "count(follow(@invoice/doc(no: *), 1))", error="E_FORMULA_PLACEMENT")
body("follow-other-class", "The link names customers, and the target takes no customer's keys.", b,
     "count(follow(@invoice/customer(no: *), @doc_date(doc: *)))", error="E_FORMULA_JOIN")
value("has-value", "How many invoices have a document whose date is recorded.", b,
      "count(filter(has_value(@invoice/doc(no: *), @doc_date(doc: *)), r -> r))", num("3"))
value("has-value-false", "A link to nothing recorded is false, not a fault.", b,
      "count(filter(has_value(@invoice/doc(no: *), @fee(no: *)), r -> not r))", num("3"))
value("group-sum", "The invoices' net by the date of their document: 100 and 200 + 300.", b,
      "at(group(@invoice/net(no: *), follow(@invoice/doc(no: *), @doc_date(doc: *)), sum), 2026-02-15)", num("500"))
value("group-count", "Two dates, so two groups.", b,
      "count(group(@invoice/net(no: *), follow(@invoice/doc(no: *), @doc_date(doc: *)), max))", num("2"))
value("group-member-without-by", "A member with no value to group by is absent, never left out.", b,
      "count(group(@invoice/net(no: *), @paid(no: *), sum))", None, error="E_FORMULA_ABSENT")
body("group-by-object-and-plain", "The key by holds what by's values hold: customers on one side, plain strings on the other, never "
     "equal.", b, "sum(group(@invoice/net(no: *), @invoice/customer(no: *), sum) + "
     "group(@invoice/net(no: *), @invoice/doc(no: *), sum))", error="E_FORMULA_JOIN")
unnamed = books()
followed = F.define(f"{H}/q", sig([], COUNT), unnamed.full("count(follow(@invoice/customer(no: *), @customer/name(id: *)))"),
                    unnamed.env("q", sig([], COUNT)))
del unnamed.cl[f"{H}/customer"]
cell("follow-class-not-bound", "The link's class is looked at when the formula is defined and never at evaluation: here it is no "
     "longer bound, and the keys say all that is needed.", unnamed, "q", num("3"), {}, extra=[(f"{H}/q", followed)])
wrong = books().put("paid", text("50"), no=text("i2"))
value("stored-other-type", "A text recorded for a function that returns a number, before 8.1 refused it: the evaluation does not go "
      "on with it.", wrong, 'if @paid(no: "i2") = 50 then 1 else 0', None, error="E_RETURN_TYPE")
value("stored-other-type-in-a-slice", "One such member among good ones: no fault, so otherwise does not catch it.", wrong,
      "otherwise(sum(@paid(no: *)), 0)", None, error="E_RETURN_TYPE")
value("object-equals-this", "The net of the invoices whose customer is this one: 100 + 300.", b,
      "sum(for_each(@invoice/net(no: *), filter(@invoice/customer(no: *), c -> c = this)))", num("400"), [("id", S)],
      {"id": text("c1")}, method_of="customer")
value("object-returned", "An object as the value of a body.", b, "@customer(id)", text(f'{H}/customer(id:"c1")'), [("id", S)],
      {"id": text("c1")}, back("customer"))
body("object-other-class", "An object compared with links to another class can never be equal.", b,
     "count(filter(@customer/region(id: *), r -> r = this))", [("id", S)], error="E_FORMULA_JOIN", method_of="customer")
body("object-arithmetic", "this is no operand of arithmetic.", b, "this + 1", [("id", S)], error="E_FORMULA_RESERVED",
     method_of="customer")
body("link-chain", "this.customer().region().label(): two recorded links in a row.", b, "this.customer().region().label()",
     [("no", S)], "string", method_of="invoice")
value("link-chain", "i2's customer is c2, whose region is s.", b, "this.customer().region().label()", text("south"),
      [("no", S)], {"no": text("i2")}, "string", method_of="invoice")

# ---------------------------------------------------------------------------
# 16.1 extent.objects_from, and 15.13 for_each.


def cls_vec(name, description, methods, extent, error=None, **more):
    b = books()
    b.stored("invoice/one", [("no", S), ("line", S)])
    src = b.source("invoice", [("no", SK)], methods, extent=extent, **more)
    env = {"functions": list(b.fn.values()), "classes": [b.cl[f"{H}/customer"], b.cl[f"{H}/invoice"]], "definer": H}
    add(("invalid/class-layer-" if error else "class/layer-") + name, "class", description, error, name=f"{H}/invoice",
        input=json.dumps(src, indent=2), env=env)


cls_vec("extent-objects-from", "The objects are the cells of a stored method that takes exactly the class keys.", ["gross", "net"],
        {"objects_from": ["net"]})
cls_vec("extent-objects-from-two", "Two methods, sorted.", ["doc", "net"], {"objects_from": ["doc", "net"]})
cls_vec("extent-objects-from-unsorted", "objects_from is a sorted set.", ["doc", "net"], {"objects_from": ["net", "doc"]}, "E_CANON_SET")
cls_vec("extent-objects-from-computed", "A computed method lists no objects.", ["gross", "net"], {"objects_from": ["gross"]}, "E_CLASS_MEMBER")
cls_vec("extent-objects-from-further-argument", "The method takes more than the class keys.", ["net", "one"], {"objects_from": ["one"]},
        "E_CLASS_MEMBER")
cls_vec("extent-objects-from-unknown", "objects_from names no method of the class.", ["net"], {"objects_from": ["doc"]}, "E_CLASS_MEMBER")
cls_vec("extent-objects-from-and-keys", "objects_from and keys are two lists of the same objects.", ["net"],
        {"objects_from": ["net"], "keys": h(b.fn[f"{H}/invoice/net"])}, "E_CLASS_MEMBER")
sub = books()
add("class/layer-extent-not-inherited", "class", "A subclass has no list of its parent's: it names its own.",
    name=f"{H}/credit_note", env={"functions": list(sub.fn.values()), "classes": list(sub.cl.values()), "definer": H},
    input=json.dumps({"keys": {}, "methods": {}, "order": [], "steward": STEWARD,
                      "parent": canon.class_hash(sub.cl[f"{H}/invoice"])}, indent=2))

# ---------------------------------------------------------------------------
# 16.8: a class answer names an inherited method by the class that defines it (since the classes round; no vector had it).

CN = f"{H}/credit_note"
cn = canon.define_class(CN, {"keys": {}, "methods": {}, "order": [], "steward": STEWARD,
                             "parent": canon.class_hash(sub.cl[f"{H}/invoice"])},
                        {"functions": list(sub.fn.values()), "classes": list(sub.cl.values())})


def answer(**fn):
    """The describe answer of credit_note, which writes no method; `fn`: another name for a method's function."""
    methods = {}
    for m, x in cn["methods"].items():
        s = next(d for d in sub.fn.values() if h(d) == x)["signature"]
        methods[m] = {"args": {a: d for a, d in s["args"].items() if a not in cn["keys"]},
                      "fn": fn.get(m, f"{H}/invoice/{m}"), "fn_hash": x, "returns": s["returns"]}
    return json.dumps({"class": CN, "class_hash": canon.class_hash(cn), "descriptor": cn, "kind": "class",
                       "methods": methods}, indent=2)


add("describe/layer-class-inherited", "describe", "Each inherited method's fn is its defining class's, invoice/net, not "
    "credit_note/net (16.3, 16.8 step 3).", input=answer())
add("invalid/describe-layer-class-inherited-other-method", "describe", "The method net with the fn of another method.",
    "E_DESCRIBE", input=answer(net=f"{H}/invoice/gross"))

# The two members a class answer may have besides: from_parent and linked_from.
said = json.loads(answer())
said.update({"from_parent": {"gross": f"{H}/invoice/gross"}, "linked_from": [{"class": f"{H}/payment", "method": "note"}]})
add("describe/layer-class-from-parent-linked-from", "describe", "A class answer with from_parent and linked_from: they are the "
    "mesh's statement, and a client need not check what is in them.", input=json.dumps(said, indent=2))
add("invalid/describe-layer-function-linked-from", "describe", "linked_from is a class answer's member: a function answer with it "
    "is refused, as with any member of another kind.", "E_DESCRIBE", input=json.dumps(
        {"args": {"no": S}, "fn": f"{H}/invoice/net", "fn_hash": h(sub.fn[f"{H}/invoice/net"]), "kind": "function",
         "linked_from": [{"class": f"{H}/payment", "method": "note"}], "returns": ONE}, indent=2))

GROSS, NET = "@invoice/gross(no: *)", "@invoice/net(no: *)"
body("for-each-fill", "A slice of a computed method over its class's keys is filled with the class's list at define.", b,
     f"sum({GROSS})", prints=f"sum(for_each({GROSS}, {NET}))")
body("for-each-written", "for_each written out has the hash of the filled one.", b, f"sum(for_each({GROSS}, {NET}))",
     prints=f"sum(for_each({GROSS}, {NET}))")
if VECTORS[-1]["ast_sha256"] != VECTORS[-2]["ast_sha256"]:
    raise SystemExit("the fill and the written for_each differ")
value("for-each-fill", "2 * (100 + 200 + 300).", b, f"sum({GROSS})", num("1200"))
value("for-each-filtered", "Only the invoices of a list of two.", b, f"sum(for_each({GROSS}, filter({NET}, n -> n >= 200)))", num("1000"))
value("for-each-two-lists", "Two lists are united, each key once.", b, f"sum(for_each({GROSS}, {NET}, @paid(no: *)))", num("1200"))
value("for-each-empty-list", "An empty list: the sum of nothing.", b, f"sum(for_each({GROSS}, @fee(no: *)))", num("0"))
value("for-each-member-absent", "A key of the list with no value of the read is absent, never left out.", b,
      f"sum(for_each(@paid(no: *), {NET}))", None, error="E_FORMULA_ABSENT")
body("for-each-no-list", "for_each needs a list.", b, f"sum(for_each({GROSS}))", error="E_FORMULA_ARITY")
body("for-each-not-a-read", "for_each's first argument is a read.", b, f"sum(for_each(5, {NET}))", error="E_FORMULA_PLACEMENT")
body("for-each-other-key", "A list with keys the read does not have open.", b, f"sum(for_each({GROSS}, @doc_date(doc: *)))",
     error="E_FORMULA_JOIN")
nolist = books()
nolist.cls("invoice", [("no", SK)], ["customer", "doc", "gross", "net"])
body("for-each-class-without-list", "The class names no list, so the read has no ids.", nolist, f"sum({GROSS})",
     error="E_FORMULA_UNBOUNDED")

# ---------------------------------------------------------------------------
# 5.9: several cells under one set of overrides (provisional): a batch's items (5.7), each with its request.

sys.path.append(str(HERE.parent / "crosscheck"))
import gen_vectors as gv  # noqa: E402  (the fixtures and keys; its main() is not run)
import generate_060 as g60  # noqa: E402  (the scenario fixtures; its vectors are built in memory, never written)

FX = 'rates.example.org/fx_rate(base: "EUR", quote: "USD", date: 2024-03-15)'
CONVERT = 'calc.example.net/convert(amount: 100, base: "EUR", quote: "USD", date: 2024-03-15)'
CELLS = [(CONVERT, g60.CONVERT_CELL, "120"), (FX, g60.FX_CELL, "1.2")]
ASKED = [{"cell_id": canon.cell_id(cell), "request": said} for said, cell, _ in CELLS]
FAULT = {"envelope": {"fault": "E_FORMULA_DIV_ZERO", "outcome": "not_covered"}, "request": CONVERT, "status": 404}


def items(**asof):
    return [{"envelope": g60.scenario(cell, value, g60.OV_TWO, **asof), "request": said, "status": 200}
            for said, cell, value in CELLS]


def cells(name, why, body, error=None, status=200, asof=gv.ASOF, asked=ASKED, **out):
    out = dict(out) if asof is None else dict(out, asof=asof)
    add(("invalid/layer-whatif-cells-" if error else "whatif-cells/layer-") + name, "whatif-cells", why, error,
        input=json.dumps(body, indent=2), status=status, keys=gv.ALL_KEYS, cells=asked, overrides=g60.OV_TWO, **out)


SCENARIO = {"outcome": "scenario"}
OK2 = items()
cells("two", "Two cells under one set of overrides, read as of one instant: an item for each in request order, with the text of "
      "its request.", OK2, results=[SCENARIO, SCENARIO])
cells("one-fault", "One's fault is its own; the other answers.", [FAULT, OK2[1]],
      results=[{"outcome": "not_covered"}, SCENARIO])
cells("another-cell", "An item whose envelope answers another cell fails in its place.",
      [dict(OK2[0], envelope=OK2[1]["envelope"]), OK2[1]], results=[{"error": "E_ENVELOPE"}, SCENARIO])
cells("a-fact", "A fact never answers a what-if: the item fails.", [dict(OK2[0], envelope=gv.B_OK[0]["envelope"]), OK2[1]],
      results=[{"error": "E_ENVELOPE"}, SCENARIO])
cells("refused", "An override that cannot be read refuses them all: one envelope.",
      {"error": "E_SLICE_MEMBER", "outcome": "bad_request"}, status=400, outcome="bad_request")
cells("no-request", "An item without the text of its request.", [{k: v for k, v in OK2[0].items() if k != "request"}, OK2[1]],
      "E_ENVELOPE")
cells("other-order", "Items in another order than the requests.", OK2[::-1], "E_ENVELOPE")
cells("short", "An item for one of two requests.", OK2[:1], "E_ENVELOPE")
cells("now", "No asof was sent: both say the same instant, the mesh's now.", OK2, asof=None,
      results=[SCENARIO, SCENARIO])
cells("two-instants", "No asof was sent, and the two say different instants.",
      [OK2[0], items(asof="2024-03-16T09:00:01.000000Z")[1]], "E_ENVELOPE", asof=None)


# Lists the overrides do not reach (5.9, provisional): `lists_missed`, the form only.
def lst(**args):
    return g60.FX_CELL | {"args": dict(g60.FX_CELL["args"], **args)}


def by_sid(nrs):
    return sorted(nrs, key=lambda n: canon.slice_id(n["list"]))


def by_cid(cs):
    return sorted(cs, key=canon.cell_id)


L_DATE = lst(date="*")
L_BASE = lst(base="*")
N_ONE = {"list": L_DATE, "not_added": [g60.FX_CELL], "not_removed": []}
N_BASE = {"list": L_BASE, "not_added": [g60.FX_CELL], "not_removed": by_cid([g60.FX_18, g60.GBP_CELL])}
N_TWO = by_sid([N_ONE, N_BASE])


def reach(item, nr):
    return dict(item, lists_missed=nr)


cells("lists-missed", "One item names a list the overrides do not reach, with a cell not added and nothing not removed; "
      "the other item has no such member.", [reach(OK2[0], [N_ONE]), OK2[1]], results=[SCENARIO, SCENARIO])
cells("lists-missed-two", "Two lists, in slice-id order, one with a cell not removed.", [reach(OK2[0], N_TWO), OK2[1]],
      results=[SCENARIO, SCENARIO])
cells("lists-missed-empty-array", "lists_missed is a non-empty array.", [reach(OK2[0], []), OK2[1]], "E_ENVELOPE")
cells("lists-missed-both-empty", "A list that names no cell is not stated.",
      [reach(OK2[0], [dict(N_ONE, not_added=[])]), OK2[1]], "E_ENVELOPE")
cells("lists-missed-missing-array", "Both arrays are present, even when one is empty.",
      [reach(OK2[0], [{k: v for k, v in N_ONE.items() if k != "not_removed"}]), OK2[1]], "E_ENVELOPE")
cells("lists-missed-unknown-member", "A list missed has exactly list, not_added and not_removed.",
      [reach(OK2[0], [dict(N_ONE, note="x")]), OK2[1]], "E_ENVELOPE")
cells("lists-missed-list-order", "The lists are sorted by slice id.", [reach(OK2[0], N_TWO[::-1]), OK2[1]], "E_ENVELOPE")
cells("lists-missed-cell-order", "The cells of a list are sorted by cell id.",
      [reach(OK2[0], [dict(N_BASE, not_removed=N_BASE["not_removed"][::-1])]), OK2[1]],
      "E_ENVELOPE")
cells("lists-missed-open-cell", "A cell of not_added is one cell: a slice marker in it is refused.",
      [reach(OK2[0], [dict(N_ONE, not_added=[lst(date="*")])]), OK2[1]], "E_ENVELOPE")
cells("lists-missed-not-covered", "lists_missed stands only beside a scenario.", [reach(FAULT, [N_ONE]), OK2[1]],
      "E_ENVELOPE")
cells("item-unknown-member", "An item has no member but lists_missed besides its three.",
      [dict(OK2[0], note="x"), OK2[1]], "E_ENVELOPE")


cells("no-cell-refused", "A request with an empty cells is malformed: E_SCHEMA, which the answer to a whatif request may carry.",
      {"error": "E_SCHEMA", "outcome": "bad_request"}, status=400, outcome="bad_request", asked=[])
cells("no-cell-answered", "An answer to a request of no cell.", [], "E_ENVELOPE", asked=[])

# ---------------------------------------------------------------------------
# 5.5, 5.6 (provisional): the two codes of a bad_request that one endpoint alone carries, and a page's left_out.


def envelope(name, why, body, request, error=None, status=200, **out):
    add(("invalid/envelope-layer-" if error else "envelope/layer-") + name, "envelope", why, error,
        input=json.dumps(body, indent=2), status=status, keys=gv.ALL_KEYS, request=request, **out)


def page(count, **reasons):
    return gv.slice_page([gv.M(gv.R_CHF), gv.M(gv.R_GBP)], left_out={"count": count, "reasons": reasons})


CELL_REQUEST = {"asof": gv.ASOF, "cell_id": canon.cell_id(g60.CONVERT_CELL)}
UNBOUNDED = {"detail": "the argument quote has no extent", "error": "E_FORMULA_UNBOUNDED", "outcome": "bad_request"}
MALFORMED = {"error": "E_SCHEMA", "outcome": "bad_request"}
envelope("slice-left-out", "A page that says how many cells of its range gave no member, and why: two faults and one outcome.",
         page(3, E_FORMULA_DIV_ZERO=2, not_covered=1), gv.SLICE_REQUEST, outcome="ok",
         results=[{"outcome": "ok", "receipt_hash": canon.receipt_hash(r), "trust": "primary"} for r in (gv.R_CHF, gv.R_GBP)])
envelope("slice-left-out-not-the-sum", "count is the sum of the reasons.", page(4, E_FORMULA_DIV_ZERO=2, not_covered=1),
         gv.SLICE_REQUEST, "E_ENVELOPE")
envelope("slice-left-out-zero", "left_out is absent when none was left out, never a count of 0.", page(0), gv.SLICE_REQUEST,
         "E_ENVELOPE")
envelope("slice-unbounded", "A computed function's slice whose cells cannot be listed: the code, and a text that says why.",
         UNBOUNDED, gv.SLICE_REQUEST, status=400, outcome="bad_request")
envelope("cell-unbounded", "E_FORMULA_UNBOUNDED is the slice endpoint's: refused in the answer to a cell request.", UNBOUNDED,
         CELL_REQUEST, "E_ENVELOPE", status=400)
envelope("cell-schema", "E_SCHEMA answers a whatif request: refused in the answer to a cell request without overrides.", MALFORMED,
         CELL_REQUEST, "E_ENVELOPE", status=400)


def main():
    for vec in VECTORS:
        path = OUT / f"{vec['id']}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(vec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
