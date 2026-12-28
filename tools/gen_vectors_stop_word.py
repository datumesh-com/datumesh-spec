#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Vectors of the word that stops (provisional; SPEC.md 5.5, 15.7, 15.12, 15.13): stop(text), and what otherwise catches.

The outputs are what tools/formula.py and tools/canon.py give. Every body, value, code, text, cell, fuel, tx and asof is also
stated here by hand, from the text, and the build fails when the two differ.

    python3 tools/gen_vectors_stop_word.py         # write vectors/{formula,formula-eval,envelope,invalid}/*stop-*
    python3 -c "import gen_vectors_stop_word"       # (from tools/) build them in memory: VECTORS

The world: data.example.org records the state of the lines 1, 2 and 3. calc.example.net/line can stop: at state 2 it does, at
state 0 it divides by zero, else it is 10 / state. calc.example.net/plain is the same without the stop.
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))
import canon  # noqa: E402
import formula as F  # noqa: E402

OUT = HERE.parent / "vectors"
VECTORS = []
C, Q = "calc.example.net", "calc.example.net/q"
BOUND = "2026-01-01T00:00:00.000000Z"
T1, T2, T3 = (f"2026-02-0{i}T00:00:00.000000Z" for i in (1, 2, 3))
ASOF = "2026-06-01T00:00:00.000000Z"
ZERO = "0001-01-01T00:00:00.000000Z"
ONE = {"type": "number", "unit": "1"}
GBP = {"type": "number", "unit": "GBP"}
K = {"k": {"type": "number", "unit": "1", "valid": False}}
LISTED = {"k": dict(K["k"], extent={"hi": "3", "lo": "1"})}
NOT_IN_ORDER = "The line is not in order: ask state"


def num(v):
    return {"type": "number", "value": v}


def sig(args, ret):
    return {"args": args, "order": list(args), "returns": ret}


def full(source):
    """@name in a source is a name of calc.example.net."""
    return source.replace("@", C + "/")


STATE = {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": sig(K, ONE)}
FUNCTIONS = {"data.example.org/state": STATE}


def define(name, source, args=None, ret=ONE):
    d = F.define(f"{C}/{name}", sig(LISTED if args is None else args, ret), full(source), {"functions": FUNCTIONS, "aliases": {}})
    FUNCTIONS[f"{C}/{name}"] = d


define("line", 'if data.example.org/state(k: k) = 2 then stop("' + NOT_IN_ORDER + '") else 10 / data.example.org/state(k: k)')
define("plain", "10 / data.example.org/state(k: k)")
define("above", "@line(k: k) + 1")
define("total", "sum(@line(k: *))", {})
define("plain_total", "sum(@plain(k: *))", {})
B = "books.example.org/closed"  # a function of another host, which stops
OF_B = F.define(B, sig(LISTED, ONE), 'if k = 2 then stop("The books of this period are open") else k', {"functions": {}, "aliases": {}})
define("in_order", 'if data.example.org/state(k: 1) = 2 then stop("The first line is not in order") else 0', {})
define("empty", "max(data.example.org/state(k: [8..9]))")


def states(*values):
    """The receipts of the lines' states, line 1 recorded at T1, 2 at T2, 3 at T3; None: not recorded."""
    return [F.stored_receipt(STATE, "data.example.org/state", {"k": num(str(i + 1))}, num(v), t)
            for i, (v, t) in enumerate(zip(values, (T1, T2, T3))) if v is not None]


def add(id_, kind, description, error=None, **fields):
    vec = {"id": id_, "kind": kind, "description": "stop: " + description, "valid": error is None}
    vec.update(fields)
    if error is not None:
        vec["error"] = error
    vec = canon.copy_json(vec)
    got = canon.run_vector(vec)
    if got.get("error") != error:
        raise SystemExit(f"{id_}: expected {error}, the reference gives {got.get('detail', got)}")
    if error is None:
        for k in ("ast", "ast_sha256", "body", "inputs", "returns", "asof_dependent", "lineage", "tx", "receipt_asof",
                  "fuel_used", "receipt_hash", "value", "outcome"):
            if k in got and k not in vec:
                vec[k] = got[k]
    bad = canon.check_vector(vec)
    if bad:
        raise SystemExit(f"{id_}: {bad}")
    VECTORS.append(vec)


def body(name, description, source, printed=None, ret=ONE, args=K, error=None):
    fields = {} if error else {"body": full(printed or source) + "\n"}
    if not error and ret != ONE:  # what the stop took from the other branch, or from the signature
        fields["returns"] = ret if isinstance(ret, dict) else {"type": ret}
    env = {"name": Q, "signature": sig(args, ret), "functions": FUNCTIONS, "aliases": {}}
    add(("invalid/formula-stop-" if error else "formula/stop-") + name, "formula", description, error, input=full(source), env=env,
        **fields)


def value(name, description, source, receipts, want=None, fuel_used=None, known=None, tx=None, lineage=None, error=None, stop=None,
          fuel=None):
    """The cell q() with this body. want: its value; stop: (the cell that stops, the text)."""
    functions = dict(FUNCTIONS, **({B: OF_B} if B in source else {}))
    d = F.define(Q, sig({}, ONE), full(source), {"functions": functions, "aliases": {}})
    world = {"functions": {n: {"bound": BOUND, "descriptor": x} for n, x in list(functions.items()) + [(Q, d)]},
             "receipts": receipts}
    fields = {"world": world, "cell": {"args": {}, "fn": Q}, "asof": ASOF}
    if fuel is not None:
        fields["fuel"] = fuel
    if stop is not None:
        fields["stop"] = {"cell": full(stop[0]), "text": stop[1]}
    if error is None:
        fields.update(value=num(want), fuel_used=fuel_used, receipt_asof=known, tx=tx)
        if lineage is not None:
            fields["lineage"] = lineage
    add(("invalid/formula-eval-stop-" if error else "formula-eval/stop-") + name, "formula-eval", description, error, **fields)


def envelope(name, description, env, error=None, status=404):
    fields = {"input": json.dumps(env, ensure_ascii=False), "status": status, "keys": {}, "request": {"cell_id": canon.sha256_hex(b"any cell")}}
    if error is None:
        fields["outcome"] = "not_covered"
    add(("invalid/envelope-stop-" if error else "envelope/stop-") + name, "envelope", description, error, **fields)


# ---- where it stands (15.7) ------------------------------------------------------------------------------------------------------
body("branch", "A branch of if: it is of the type and unit of the other branch.",
     'if k = 0 then 0 GBP else stop("The books do not balance")', ret=GBP)
body("first-branch", "Either branch, and Excel's form of if.", 'if(k = 0, stop("No lines"), k)', 'if k = 0 then stop("No lines") else k')
body("whole-body", "A function that always stops is of the type it declares.", 'stop("Not in use any more")', ret="date")
body("both-branches", "Both branches stop, where a result can stand.", 'if k = 0 then stop("a") else stop("b")', ret="string")
body("let-body", "The body of a let.", 'let x = k + 1 in if x > 3 then stop("Too many") else x')
body("let-body-alone", "The body of a let that is nothing else.", 'let x = k in stop("Not yet")')
body("fallback", "The fallback of otherwise: an absence made a stop.", 'otherwise(last(data.example.org/state(k: *)), stop("No line is recorded"))')
body("label", "Its parameter is text; the printer writes it by position.", 'if k = 0 then 1 else stop(text: "Say ""why""")',
     'if k = 0 then 1 else stop("Say ""why""")')
body("operand-of-if", "An if with one stop is an operand like any other.", '1 + (if k = 0 then 2 else stop("x"))')
body("in-lambda", "A branch in the lambda of map.", 'sum(map(data.example.org/state(k: *), x -> if x < 0 then stop("Below 0") else x))')

body("operand", "Not an operand: the sum has no result to stand for.", '1 + stop("x")', error="E_FORMULA_PLACEMENT")
body("operand-both-branches", "Nor an operand by way of an if that always stops.", '1 + (if k = 0 then stop("a") else stop("b"))',
     error="E_FORMULA_PLACEMENT")
body("condition", "Not a condition.", 'if stop("x") then 1 else 2', error="E_FORMULA_PLACEMENT")
body("let-value", "Not the value of a let.", 'let x = stop("x") in 1', error="E_FORMULA_PLACEMENT")
body("argument", "Not an argument of a function.", 'max(1, stop("x"))', error="E_FORMULA_PLACEMENT")
body("read-argument", "Not an argument of a read.", '@line(k: stop("x"))', error="E_FORMULA_PLACEMENT")
body("otherwise-first", "Not what otherwise looks at: nothing would come of it.", 'otherwise(stop("x"), 1)', error="E_FORMULA_PLACEMENT")
body("lambda-body", "Not the whole body of a lambda.", 'sum(map(data.example.org/state(k: *), x -> stop("x")))', error="E_FORMULA_PLACEMENT")
body("text-empty", "The text says why, so it is not empty.", 'if k = 0 then 1 else stop("")', error="E_FORMULA_ENUM")
body("text-put-together", "The text is written out, not put together.", 'if k = 0 then 1 else stop("Line " & text(k))', error="E_FORMULA_ENUM")
body("text-from-argument", "Nor an argument's value.", "if t = \"\" then 1 else stop(t)", args={"t": {"type": "string", "valid": False}},
     error="E_FORMULA_ENUM")
body("text-missing", "There is always a text.", "if k = 0 then 1 else stop()", error="E_FORMULA_ARITY")
body("text-control", "The rules of a string literal hold.", 'if k = 0 then 1 else stop("a\tb")', error="E_FORMULA_STRING")
body("unit-of-other-branch", "It takes the other branch's unit, and does not hide a wrong one.", 'if k = 0 then 0 EUR else stop("x")', ret=GBP,
     error="E_FORMULA_RETURN_UNIT")

# ---- nothing catches it (15.12) ---------------------------------------------------------------------------------------------------
# One line costs: if 1, = 1, the read 1 + its argument 1 + the cell 1, 2 1: 6; then stop 1, or / 1, 10 1, the read 3: 5.
LINE_STOPS, LINE_GOES_ON, PLAIN = 6 + 1, 6 + 5, 5
SECOND = ("@line(k: 2)", NOT_IN_ORDER)
value("alone", "The cell that reads a cell that stopped has stopped, with its text and its cell.", "@line(k: 2)", states("1", "2", "1"),
      error="E_FORMULA_STOP", stop=SECOND)
value("two-levels-up", "However many cells are between.", "@above(k: 2) * 2", states("1", "2", "1"), error="E_FORMULA_STOP", stop=SECOND)
value("own-body", "The cell whose own formula stops.", 'if 1 = 1 then stop("Closed") else 1', [], error="E_FORMULA_STOP", stop=("@q()", "Closed"))
value("otherwise", "otherwise does not catch it.", "otherwise(@line(k: 2), 7)", states("1", "2", "1"), error="E_FORMULA_STOP", stop=SECOND)
value("list", "A list with a member that stops is that stop.", "sum(@line(k: *))", states("1", "2", "1"), error="E_FORMULA_STOP", stop=SECOND)
value("list-count", "count too: it needs every member.", "if count(@line(k: *)) > 0 count then 1 else 2",
      states("1", "2", "1"), error="E_FORMULA_STOP", stop=SECOND)
value("otherwise-list", "otherwise over the list does not catch it.", "otherwise(sum(@line(k: *)), 7)", states("1", "2", "1"),
      error="E_FORMULA_STOP", stop=SECOND)
value("otherwise-list-above", "Nor over a cell that holds the list.", "otherwise(@total(), 7)", states("1", "2", "1"), error="E_FORMULA_STOP",
      stop=SECOND)
value("for-each", "Nor over a list of recorded keys.", "otherwise(sum(for_each(@line(k: *), data.example.org/state(k: *))), 7)", states("1", "2", "1"),
      error="E_FORMULA_STOP", stop=SECOND)
value("other-host", "The cell is another host's: its text and its call are passed on as they are.", f"otherwise(sum({B}(k: *)), 7)", [],
      error="E_FORMULA_STOP", stop=(f"{B}(k: 2)", "The books of this period are open"))
value("two-stops", "Of two stops in a list the first in key order.", "sum(@line(k: *))", states("2", "1", "2"), error="E_FORMULA_STOP",
      stop=("@line(k: 1)", NOT_IN_ORDER))
value("after-fault", "Line 1 divides by zero, line 2 stops: the fault does not hide the stop.", "otherwise(sum(@line(k: *)), 7)",
      states("0", "2", "1"), error="E_FORMULA_STOP", stop=SECOND)
value("after-unrecorded", "Line 1 is not recorded, line 3 stops.", "otherwise(sum(@line(k: *)), 7)", states(None, "1", "2"),
      error="E_FORMULA_STOP", stop=("@line(k: 3)", NOT_IN_ORDER))
value("after-fault-one-level-up", "above has no stop of its own; it reads line, which can stop.", "otherwise(sum(@above(k: *)), 7)",
      states("0", "2", "1"), error="E_FORMULA_STOP", stop=SECOND)
value("after-fault-out-of-fuel", "Fuel 30: 3 nodes, line 1 with its fault 11, line 2 11, and 5 are left for line 3. The list was not looked "
      "through, so the answer is no fallback.", "otherwise(sum(@line(k: *)), 7)", states("0", "1", "1"), error="E_FORMULA_BUDGET", fuel=30)

# ---- where nothing stops ----------------------------------------------------------------------------------------------------------
value("fault-caught", "line can stop, and none does: line 1 divides by zero, the other two are looked at, then the fallback. Every line "
      "counts for the asof: T3 is line 3's.", "otherwise(sum(@line(k: *)), 7)", states("0", "1", "1"), "7",
      2 + 1 + 3 * LINE_GOES_ON + 1, T3, ZERO, [])
value("fault-caught-plain", "The same without a stop: the first fault ends the read, as before. Only line 1 counts.",
      "otherwise(sum(@plain(k: *)), 7)", states("0", "1", "1"), "7", 2 + 1 + PLAIN + 1, T1, ZERO, [])
value("branch-not-chosen", "A stop in a branch that is not chosen does nothing.", 'if 1 = 1 then 5 else stop("x")', [], "5", 5, ZERO, ZERO, [])
value("fallback-not-needed", "Nor in a fallback that is not needed.", 'otherwise(sum(@plain(k: [2..2])), stop("x"))', states("0", "1", "2"), "10",
      2 + 3 + PLAIN + 1 + 1 + 1, T2, T2)
value("not-in-the-read", "A member outside the read does not stop it.", "sum(@line(k: [3..3]))", states("1", "2", "1"), "10",
      1 + 3 + LINE_GOES_ON + 1 + 1 + 1, T3, T3)
value("list-whole", "No line stops: 10 + 10 + 5.", "sum(@line(k: *))", states("1", "1", "4"), "22.5", 1 + 1 + 3 * LINE_GOES_ON + 1 + 3 + 3, T3, T3)
value("check-inside", "What stands after a fault is not evaluated: the list is absent, so in_order, which would stop, is not read. Write the "
      "check outside (next vector).", "otherwise(sum(@plain(k: *)) + @in_order(), 7)", states("2", "0", "1"), "7", 3 + 1 + 2 * PLAIN + 1, T2, ZERO, [])
value("check-outside", "The same check outside otherwise.", "@in_order() + otherwise(sum(@plain(k: *)), 7)", states("2", "0", "1"),
      error="E_FORMULA_STOP", stop=("@in_order()", "The first line is not in order"))

# ---- what otherwise catches: the table of 15.12 -------------------------------------------------------------------------------------
value("table-fault", "A division by zero read alone is not caught.", "otherwise(@plain(k: 1), 7)", states("0", "1", "1"), error="E_FORMULA_DIV_ZERO")
value("table-fault-list-above", "In a list, and that list in a cell of its own: caught.", "otherwise(@plain_total(), 7)", states("0", "1", "1"), "7",
      1 + 1 + 1 + 1 + 1 + PLAIN + 1, T1, ZERO, [])
value("table-not-covered", "A recorded cell that is not there, read alone: not caught.", "otherwise(@plain(k: 1), 7)", states(None, "1", "1"),
      error="E_FORMULA_NOT_COVERED")
value("table-not-covered-list", "In a list: caught.", "otherwise(sum(@plain(k: *)), 7)", states(None, "1", "1"), "7", 2 + 1 + PLAIN + 1, BOUND, ZERO, [])
value("table-empty", "An aggregate that needs members, over none: caught where it is read.", "otherwise(@empty(k: 1), 7)", states("1", "1", "1"), "7",
      1 + 1 + 1 + 1 + 5 + 1, BOUND, ZERO, [])

# ---- the envelope (5.5) -----------------------------------------------------------------------------------------------------------
TEXT = "The books do not balance: ask difference"
CALL = f"{C}/line(k: 2)"
envelope("cell", "not_covered with the text, and the cell whose formula stopped.",
         {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"cell": CALL, "text": TEXT}})
envelope("text-alone", "The text alone: a stop in a formula that is no cell.",
         {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"text": TEXT}})
envelope("cell-of-another-host", "A formula here read a cell of another mesh, which answered with a stop (9.6).",
         {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"cell": f"{B}(k: 2)", "text": "The books of this period are open"}})
envelope("text-longest", "1024 bytes.", {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"text": "é" * 512}})
envelope("missing", "The text always comes with the fault.", {"fault": "E_FORMULA_STOP", "outcome": "not_covered"}, "E_ENVELOPE")
envelope("other-fault", "And with no other.", {"fault": "E_FORMULA_ABSENT", "outcome": "not_covered", "stop": {"text": TEXT}}, "E_ENVELOPE")
envelope("no-fault", "Nor alone.", {"outcome": "not_covered", "stop": {"text": TEXT}}, "E_ENVELOPE")
envelope("other-outcome", "Nor with another outcome.", {"error": "E_EVAL_UNAVAILABLE", "outcome": "error", "stop": {"text": TEXT}}, "E_ENVELOPE",
         status=503)
envelope("text-empty", "It is not empty.", {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"text": ""}}, "E_ENVELOPE")
envelope("text-control", "The string rules (3.5), as for a withdrawal's reason.",
         {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"text": "one\ntwo"}}, "E_ENVELOPE")
envelope("text-long", "1025 bytes.", {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"text": "é" * 512 + "x"}}, "E_ENVELOPE")
envelope("other-member", "cell and text, nothing else.",
         {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": {"at": T1, "text": TEXT}}, "E_ENVELOPE")
envelope("a-string", "An object, not a string.", {"fault": "E_FORMULA_STOP", "outcome": "not_covered", "stop": TEXT}, "E_ENVELOPE")


def main():
    for vec in VECTORS:
        path = OUT / f"{vec['id']}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(vec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
