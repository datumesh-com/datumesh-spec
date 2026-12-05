# SPDX-License-Identifier: Apache-2.0
"""spec-0.7.3 (drafted as spec-0.7.2-x), the dialect's arithmetic stated, with the full decimal set (SPEC 11, 15.9.2, 15.9.4, 15.10; D135).

Written by the test writer before the implementation (CONTRACT-spec-0.7.2-x.md). What each part needs:

(a) Negation and the range rule: tools/fdecimal.py's neg raises E_FORMULA_RANGE for a positive operand of 128
    characters (15.9.2), at fdecimal, at run_case and through the evaluator (tools/formula.py).
(b) The sample vectors `decimal/sample-*` (tools/gen_vectors_x_sample.py): 53 files, 25,556 cases, the ops of the
    kind decimal's table (11); every case agrees with tools/fdecimal.py (run_case, through tools/canon.py), which
    must know the new ops (it may hand dates, year_fraction, interpolate, convert and expr to tools/formula.py).
    Kept in full: the 116 exp hard cases (61 in sample-exp, the 55 of sample-exp-hard-x55), the 11 redrawn atan2
    lines (gen_vectors_x_sample.ATAN2_REDRAWN, the lines that crossed the 128-character limit) and the 124 neg
    range cases.
(c) The second reference tools/decimal_ref.py (the experiments' ref.py, as written) agrees with every sample case.
(d) tools/gen_decimal_full.py (the experiments' gen.py, importing decimal_ref as ref) regenerates the first cases
    of every file; they equal the sample's lines with those numbers, and tools/fdecimal.py agrees with them.
(e) vectors-full/decimal/SHA256SUMS lists the 53 files of the full set; when the environment variable
    DATUMESH_DECIMAL_FULL names a directory holding the asset, every checksum matches and the sample rebuilds from
    it exactly (skipped, not failed, without it).
(f) crosscheck/decimal_full.py, for `crosscheck/run.sh --full`: checks a directory against the sums and turns each
    line into a case of the kind decimal.
(g) SPEC.md states the rules.

decimal_ref sets the thread's decimal context to 1,000 digits on import (its README's trap); every use here runs
inside decimal.localcontext, so no other test sees a changed context.
"""

import decimal
import gzip
import hashlib
import importlib
import json
import os
import pathlib
import random
import shutil
import sys
import tempfile
import unittest

from helpers import ROOT, canon  # noqa: F401  (puts tools/ on sys.path)
import fdecimal  # noqa: E402
from fdecimal import ArithmeticFault, Dec  # noqa: E402
import gen_vectors_x_sample as XS  # noqa: E402

SPEC = (ROOT / "SPEC.md").read_text(encoding="utf-8")
SUMS = ROOT / "vectors-full" / "decimal" / "SHA256SUMS"
SAMPLES = sorted((v for v in canon.load_vectors() if v["id"].startswith("decimal/sample-")), key=lambda v: v["id"])
BY_SOURCE = {v["source"][:-len(".jsonl.gz")]: v for v in SAMPLES}
WIDE = decimal.Context(prec=1000, rounding=decimal.ROUND_HALF_EVEN, Emin=-999999, Emax=999999)
FULL_FILES = 53
FULL_VECTORS = 4803056
HARD_CASES = {"exp": 61, "exp_hard_x55": 55}  # 116, the user's ruling of 4 Dec
REGENERATE = 40  # cases per file regenerated in (d)

NEW_OPS = {"round_up", "round_down", "neg", "abs", "floor", "ceiling", "pi", "cmp", "count", "min", "max", "year",
           "month", "day", "weekday", "business_days", "year_fraction", "interpolate", "convert", "expr"}
OLD_OPS = {"add", "sub", "mul", "div", "power", "sqrt", "exp", "ln", "pow", "sin", "cos", "atan2", "haversine", "sum",
           "mean", "median", "stdev", "stdev_p", "round", "mod"}


def cmp_code(c):
    return str(sum(w for w, ok in ((1, c < 0), (2, c <= 0), (4, c > 0), (8, c >= 0), (16, c == 0), (32, c != 0)) if ok))


def _tree(s):
    """A fully parenthesised expression over + - * / and names, as a tree (the experiments' verify.py)."""
    s = s.strip()
    if s[0] != "(":
        return s
    depth = 0
    for i, ch in enumerate(s[1:-1], 1):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch in "+-*/" and s[i - 1] == " " and s[i + 1] == " ":
            return (ch, _tree(s[1:i - 1]), _tree(s[i + 2:-1]))
    raise ValueError(s)


def ref_case(ref, op, case):
    """One case of the kind decimal by tools/decimal_ref.py: its canonical result or fault code."""
    import datetime as dt
    D = decimal.Decimal

    def day(s):
        return dt.date(int(s[:4]), int(s[5:7]), int(s[8:]))

    if op == "expr":
        import gen_decimal_full as gen
        try:
            return ref.canonical(gen.ev(_tree(case[0]), {k: D(v) for k, v in case[1].items()}))
        except ref.Fault as e:
            return str(e)
    if op == "cmp":
        return cmp_code(ref.compare(D(case[0]), D(case[1])))
    if op == "year_fraction":
        return ref.run(ref.year_fraction, day(case[0]), day(case[1]), case[2])
    if op in ("year", "month", "day", "weekday"):
        return ref.run(getattr(ref, op), day(case[0]))
    if op == "business_days":
        return ref.run(ref.business_days, day(case[0]), day(case[1]))
    if op == "interpolate":
        return ref.run(ref.interpolate, [(D(k), D(v)) for k, v in case[0]], D(case[1]))
    if op == "convert":
        return ref.run(ref.convert, D(case[0]), case[1], case[2])
    xs = [D(a) for a in case]
    aggregates = {"sum": ref.sum_, "mean": ref.mean, "median": ref.median, "stdev": ref.stdev, "stdev_p": ref.stdev_p,
                  "min": ref.min_, "max": ref.max_, "count": lambda v: D(len(v))}
    if op in aggregates:
        return ref.run(aggregates[op], xs)
    f = {"add": ref.add, "sub": ref.sub, "mul": ref.mul, "div": ref.div, "neg": ref.neg, "abs": ref.abs_,
         "floor": ref.floor, "ceiling": ref.ceiling, "power": ref.power, "pow": ref.power, "round": ref.round_,
         "round_up": ref.round_up, "round_down": ref.round_down, "mod": ref.mod, "sqrt": ref.sqrt, "exp": ref.exp,
         "ln": ref.ln, "sin": ref.sin, "cos": ref.cos, "atan2": ref.atan2, "pi": ref.pi, "haversine": ref.haversine}[op]
    return ref.run(f, *xs)


def import_second_reference():
    """tools/decimal_ref.py, imported without leaving its 1,000-digit context on the thread."""
    with decimal.localcontext():
        return importlib.import_module("decimal_ref")


def import_generator():
    with decimal.localcontext():
        import_second_reference()
        return importlib.import_module("gen_decimal_full")


# ---------------------------------------------------------------------------------------------------------- (a)
class NegationRange(unittest.TestCase):
    """15.9.2: unary minus is subject to the range rule like any intermediate."""

    def test_fdecimal_neg_of_a_128_character_positive_number(self):
        for text in ("1" * 128, "9" * 128, "0." + "1" * 126, "12345." + "6" * 122):
            with self.subTest(text[:12]):
                self.assertEqual(len(text), 128)
                with self.assertRaises(ArithmeticFault) as cm:
                    fdecimal.neg(Dec.parse(text))
                self.assertEqual(cm.exception.code, "E_FORMULA_RANGE")

    def test_run_case_neg(self):
        self.assertEqual(fdecimal.run_case("neg", ["7" * 128]), "E_FORMULA_RANGE")

    def test_what_still_fits(self):
        self.assertEqual(str(fdecimal.neg(Dec.parse("1" * 127))), "-" + "1" * 127)
        self.assertEqual(str(fdecimal.neg(Dec.parse("-" + "1" * 127))), "1" * 127)
        self.assertEqual(str(fdecimal.neg(Dec.parse("0"))), "0")

    def test_abs_floor_ceiling_never_lengthen(self):
        for text in ("-" + "9" * 125 + ".5", "-0." + "0" * 124 + "1", "9" * 126 + ".5", "-" + "1" * 127):
            with self.subTest(text[:12]):
                self.assertLessEqual(len(text), 128)
                for f in (fdecimal.abs_, fdecimal.floor, fdecimal.ceiling):
                    self.assertLessEqual(len(str(f(Dec.parse(text)))), 128)

    def test_through_the_evaluator(self):
        import formula
        import gen_formula as G
        sig = {"args": {"a": {"type": "number", "unit": "1", "valid": False}}, "order": ["a"],
               "returns": {"type": "number", "unit": "1"}}

        def value(source, a):
            d = formula.define("calc.example.net/f", sig, source, {"functions": {}})
            w = formula.World({"calc.example.net/f": {"descriptor": d, "bound": G.BOUND}})
            try:
                return w.get("calc.example.net/f", {"a": {"type": "number", "value": a}}, G.LATER).receipt["value"]
            except formula.FormulaError as e:
                return e.code
        self.assertEqual(value("-a", "1" * 128), "E_FORMULA_RANGE")
        self.assertEqual(value("-a", "1" * 127), "-" + "1" * 127)
        self.assertEqual(value("0 - a", "1" * 128), "E_FORMULA_RANGE")  # as subtraction always was


# ---------------------------------------------------------------------------------------------------------- (b)
class SampleVectors(unittest.TestCase):
    def test_files_and_counts(self):
        self.assertEqual(len(SAMPLES), 53)
        self.assertEqual(sum(len(v["cases"]) for v in SAMPLES), 25556)
        self.assertEqual({v["op"] for v in SAMPLES}, OLD_OPS | NEW_OPS)
        for vec in SAMPLES:
            with self.subTest(vec["id"]):
                self.assertEqual(vec["kind"], "decimal")
                self.assertTrue(vec["valid"])
                self.assertEqual(len(vec["cases"]), len(vec["results"]))
                self.assertEqual(len(vec["cases"]), len(vec["lines"]))
                self.assertEqual(vec["lines"], sorted(set(vec["lines"])))
                self.assertEqual(len(vec["cases"]), {"pi": 1, "exp_hard_x55": 55}.get(vec["source"][:-9], 500))
                self.assertEqual(vec["op"], XS.op_of(vec["source"][:-len(".jsonl.gz")]))
                if vec["op"] in XS.MPDECIMAL_OPS:
                    self.assertEqual(len(vec["mpdecimal"]), len(vec["cases"]))

    def test_every_case_agrees_with_the_reference(self):
        """tools/canon.py runs the kind decimal through fdecimal.run_case: every case, to the last digit."""
        for vec in SAMPLES:
            with self.subTest(vec["id"]):
                self.assertEqual(canon.check_vector(vec), [])

    def test_kept(self):
        atan2 = BY_SOURCE["atan2"]
        self.assertLessEqual(max(len(a) for c in atan2["cases"] for a in c), 128)
        # the 11 redrawn atan2 lines, in full: x = -y still, both operands canonical (4 to 105 characters)
        at = dict(zip(atan2["lines"], atan2["cases"]))
        self.assertLessEqual(XS.ATAN2_REDRAWN, set(at))
        self.assertEqual(len(XS.ATAN2_REDRAWN), 11)
        for i in sorted(XS.ATAN2_REDRAWN):
            y, x = at[i]
            self.assertEqual(x, y[1:] if y.startswith("-") else "-" + y, i)
        self.assertTrue(all(len(a) <= 128 for v in SAMPLES for a in XS.strings(v["cases"])))
        # the exp hard cases: every one counted, each the algorithm's result beside a different correctly rounded one
        for name, n in HARD_CASES.items():
            with self.subTest(name):
                vec = BY_SOURCE[name]
                self.assertEqual(vec["op"], "exp")
                diff = [i for i, r, m in zip(vec["lines"], vec["results"], vec["mpdecimal"])
                        if m is not None and not r.startswith("E_") and r != m]
                self.assertEqual(len(diff), n)
                self.assertEqual(vec["hard_cases"], n)
        self.assertEqual(sum(v.get("hard_cases", 0) for v in SAMPLES if v["op"] == "exp"), 116)
        self.assertEqual(BY_SOURCE["exp_hard_x55"]["lines"], list(range(1, 56)))  # the whole file
        neg = BY_SOURCE["neg"]
        ranges = [c for c, r in zip(neg["cases"], neg["results"]) if r == "E_FORMULA_RANGE"]
        self.assertEqual(len(ranges), 124)
        self.assertTrue(all(len(c[0]) == 128 and not c[0].startswith("-") for c in ranges))

    def test_every_fault_code_and_shape(self):
        results = {r for v in SAMPLES for r in v["results"] if r.startswith("E_")}
        self.assertEqual(results, {"E_FORMULA_RANGE", "E_FORMULA_DIV_ZERO", "E_FORMULA_DOMAIN", "E_FORMULA_EMPTY",
                                   "E_FORMULA_ABSENT"})
        conventions = {v["cases"][0][2] for v in SAMPLES if v["op"] == "year_fraction"}
        self.assertEqual(conventions, {"act/360", "act/365f", "act/act_isda", "30/360", "30e/360", "30/360_us"})
        self.assertEqual(set(BY_SOURCE["cmp"]["results"]) - {"35", "26", "44"}, set())
        self.assertTrue(all(isinstance(c[0], list) and all(len(p) == 2 for p in c[0])
                            for c in BY_SOURCE["interpolate"]["cases"]))
        self.assertTrue(all(isinstance(c[1], dict) for c in BY_SOURCE["cx_mixed"]["cases"]))

    def test_the_old_decimal_vectors_are_unchanged(self):
        import subprocess
        out = subprocess.run(["git", "-C", str(ROOT), "diff", "--name-only", "--diff-filter=MD", "0edfd28", "--",
                              "vectors/"], capture_output=True, text=True)
        if out.returncode != 0:
            self.skipTest("git history unavailable")
        self.assertEqual(out.stdout.split(), [])


# ---------------------------------------------------------------------------------------------------------- (c)
class SecondReference(unittest.TestCase):
    def test_decimal_ref_is_the_independent_reference(self):
        path = ROOT / "tools" / "decimal_ref.py"
        self.assertTrue(path.exists(), "tools/decimal_ref.py: the experiments' ref.py, brought in")
        text = path.read_text(encoding="utf-8")
        self.assertIn("import decimal as _decimal", text)
        self.assertNotIn("import fdecimal", text)  # independent: it shares no code with the first reference
        self.assertNotIn("import formula", text)

    def test_every_sample_case_agrees_with_decimal_ref(self):
        ref = import_second_reference()
        with decimal.localcontext(WIDE):
            for vec in SAMPLES:
                with self.subTest(vec["id"]):
                    bad = [(i, c, r, got) for i, c, r in zip(vec["lines"], vec["cases"], vec["results"])
                           for got in [ref_case(ref, vec["op"], c)] if got != r]
                    self.assertEqual(bad[:3], [])


# ---------------------------------------------------------------------------------------------------------- (d)
class Regenerate(unittest.TestCase):
    """The first REGENERATE cases of every file, by tools/gen_decimal_full.py (decimal_ref's results), equal the
    sample's lines of the same number, and tools/fdecimal.py agrees with each of them."""

    def test_generator_is_seeded_on_decimal_ref(self):
        path = ROOT / "tools" / "gen_decimal_full.py"
        self.assertTrue(path.exists(), "tools/gen_decimal_full.py: the experiments' gen.py, brought in")
        text = path.read_text(encoding="utf-8")
        self.assertIn("import decimal_ref as ref", text)
        self.assertIn('random.Random("xv-%s-1" % op)', text)

    def test_regenerated_cases(self):
        gen = import_generator()
        compared = agreed = 0
        with decimal.localcontext(WIDE):
            for name in gen.OPS + ["cx_div", "cx_cancel", "cx_mixed"]:
                r = random.Random("xv-%s-1" % name)
                sample = BY_SOURCE[name]
                at = dict(zip(sample["lines"], zip(sample["cases"], sample["results"])))
                for i in range(1, (1 if name == "pi" else REGENERATE) + 1):
                    if name.startswith("cx_"):
                        expr, env, res = gen.compound(name, r)
                        line = {"i": i, "op": name, "expr": expr, "args": {k: gen.C(v) for k, v in env.items()},
                                "class": name, "result": res}
                    else:
                        a, cls, res = gen.case(name, r)
                        line = {"i": i, "op": name, "args": gen.enc(a), "class": cls, "result": res}
                    if not XS.receivable(line):
                        continue
                    case = XS.case_of(name, line)
                    with self.subTest(file=name, i=i):
                        if i in at:
                            compared += 1
                            self.assertEqual(at[i], (case, res))
                        self.assertEqual(fdecimal.run_case(XS.op_of(name), case), res)
                        agreed += 1
        self.assertGreater(compared, 100)
        self.assertGreater(agreed, 1900)


# ---------------------------------------------------------------------------------------------------------- (e)
def read_sums(path):
    out = {}
    for row in path.read_text().splitlines():
        h, f = row.split()
        out[f] = h
    return out


class FullSet(unittest.TestCase):
    def test_sums_file(self):
        sums = read_sums(SUMS)
        self.assertEqual(len(sums), FULL_FILES)
        self.assertTrue(all(len(h) == 64 and set(h) <= set("0123456789abcdef") for h in sums.values()))
        names = {f[:-len(".jsonl.gz")] for f in sums}
        self.assertEqual(names, set(BY_SOURCE))
        self.assertEqual(SUMS.read_text(), "".join(f"{sums[f]}  {f}\n" for f in sorted(sums)))

    def asset(self):
        d = os.environ.get("DATUMESH_DECIMAL_FULL")
        if not d or not pathlib.Path(d).is_dir():
            self.skipTest("DATUMESH_DECIMAL_FULL does not name the full decimal set's directory")
        return pathlib.Path(d)

    def test_asset_matches_the_sums(self):
        d = self.asset()
        for f, h in read_sums(SUMS).items():
            with self.subTest(f):
                self.assertEqual(hashlib.sha256((d / f).read_bytes()).hexdigest(), h)

    def test_asset_counts_and_sample_rebuild(self):
        d = self.asset()
        files = XS.read_archive(d)
        self.assertEqual(sum(len(v) for v in files.values()), FULL_VECTORS)
        # the 11 redrawn atan2 lines: present, marked, canonical, and eligible for the sample
        redrawn = [ln for ln in files["atan2"] if "redrawn" in ln]
        self.assertEqual({ln["i"] for ln in redrawn}, XS.ATAN2_REDRAWN)
        for ln in redrawn:
            self.assertTrue(XS.receivable(ln))
            self.assertEqual(ln["args"][0], ("-" + ln["args"][1]).replace("--", ""))  # x = -y still
            self.assertIn(ln["i"], XS.ATAN2_REDRAWN)
        self.assertTrue(all(XS.receivable(ln) for lines in files.values() for ln in lines))
        # the exp hard cases: 116 marked lines, each correctly_rounded what mpdecimal gives and not the result
        for name, n in HARD_CASES.items():
            marked = [ln for ln in files[name] if XS.hard(ln)]
            self.assertEqual(len(marked), n)
            for ln in marked:
                with self.subTest(file=name, i=ln["i"]):
                    self.assertEqual(ln["hard"]["correctly_rounded"], XS.mpdecimal("exp", ln["args"]))
                    self.assertNotEqual(ln["hard"]["correctly_rounded"], ln["result"])
        self.assertEqual(sum(1 for lines in files.values() for ln in lines if XS.hard(ln)), 116)
        # and no other: every unmarked exp value is the correctly rounded one
        self.assertEqual([ln["i"] for ln in files["exp"] if not XS.hard(ln) and not ln["result"].startswith("E_")
                          and XS.mpdecimal("exp", ln["args"]) != ln["result"]], [])
        for name, lines in sorted(files.items()):
            with self.subTest(name):
                self.assertEqual(XS.text(XS.vector(name, XS.select(name, lines))),
                                 (ROOT / "vectors" / "decimal" / f"sample-{name.replace('_', '-').lower()}.json")
                                 .read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------------------------------------- (f)
class CrosscheckFull(unittest.TestCase):
    """crosscheck/decimal_full.py: check_sums(directory, sums_path) -> list of problems (a missing file, a differing
    checksum, a .jsonl.gz file the sums do not list; empty when all match); cases(directory) -> yields
    (file name, line number i, op, case, result) in the kind decimal's vocabulary, files in name order, lines in
    order, the same op and case as tools/gen_vectors_x_sample.py's op_of and case_of. run.sh --full uses it."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "crosscheck"))
        self.addCleanup(sys.path.remove, str(ROOT / "crosscheck"))
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        rows = {"neg": [{"i": 1, "op": "neg", "args": ["1" * 128], "class": "any", "result": "E_FORMULA_RANGE"}],
                "yf_30360us": [{"i": 1, "op": "yf_30360us", "args": ["2024-02-29", "2024-03-31"],
                                "class": "30/360_us", "result": "0.08333333333333333333333333333333333"}],
                "cx_div": [{"i": 1, "op": "cx_div", "expr": "(a / b)", "args": {"b": "3", "a": "1"},
                            "class": "cx_div", "result": "0.3333333333333333333333333333333333"}]}
        for name, lines in rows.items():
            with gzip.open(self.dir / f"{name}.jsonl.gz", "wt", encoding="utf-8") as fh:
                for ln in lines:
                    fh.write(json.dumps(ln, separators=(",", ":")) + "\n")
        self.sums = self.dir / "SUMS"
        self.sums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                                     for p in sorted(self.dir.glob("*.jsonl.gz"))))

    def test_check_sums(self):
        import decimal_full
        self.assertEqual(decimal_full.check_sums(self.dir, self.sums), [])
        (self.dir / "neg.jsonl.gz").write_bytes(b"x")
        self.assertEqual(len(decimal_full.check_sums(self.dir, self.sums)), 1)
        (self.dir / "neg.jsonl.gz").unlink()
        self.assertEqual(len(decimal_full.check_sums(self.dir, self.sums)), 1)
        (self.dir / "extra.jsonl.gz").write_bytes(b"")
        self.assertEqual(len(decimal_full.check_sums(self.dir, self.sums)), 2)

    def test_cases(self):
        import decimal_full
        got = list(decimal_full.cases(self.dir))
        self.assertEqual(got, [
            ("cx_div", 1, "expr", ["(a / b)", {"a": "1", "b": "3"}], "0.3333333333333333333333333333333333"),
            ("neg", 1, "neg", ["1" * 128], "E_FORMULA_RANGE"),
            ("yf_30360us", 1, "year_fraction", ["2024-02-29", "2024-03-31", "30/360_us"],
             "0.08333333333333333333333333333333333")])
        for _, _, op, case, result in got:
            self.assertEqual(fdecimal.run_case(op, case), result)

    def test_run_sh_full(self):
        run = (ROOT / "crosscheck" / "run.sh").read_text(encoding="utf-8")
        self.assertIn("--full", run)
        self.assertIn("decimal_full.py", run)
        self.assertIn("vectors-full/decimal/SHA256SUMS", run)
        self.assertIn("--full", (ROOT / "crosscheck" / "README.md").read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------------------------------------- (g)
class SpecText(unittest.TestCase):
    def test_phrases(self):
        for phrase in (
            "#### 15.9.4 Day counts", "| D135 |", "### spec-0.7.3",
            "ISDA 2006 Definitions 4.16(e)", "ISDA 2006 4.16(b)", "ISDA 2006 4.16(f), bond basis",
            "ISDA 2006 4.16(g), Eurobond basis", "Excel's `YEARFRAC` with basis 0",
            "(1) if `D1` is the last day of February, then `d2` becomes 30 when `D2` is also the last day of February, "
            "and `d1` becomes 30; (2) if `d2` is 31 and `d1`, as it now is, is 30 or 31, `d2` becomes 30; (3) if `d1` "
            "is 31 it becomes 30",
            "Unary `-` is subject to the range rule like any intermediate",
            "`v0 + ((v1 - v0) * (x - x0)) / (x1 - x0)`, in that order, each `+`, `-`, `*` and `/` a dialect operation "
            "rounded once",
            "computed exactly and rounded once",
            "**The full decimal set** (since `spec-0.7.3`, D135)", "`vectors-full/decimal/SHA256SUMS`",
            "`tools/decimal_ref.py`", "`tools/gen_decimal_full.py`", "`tools/gen_vectors_x_sample.py`",
        ):
            with self.subTest(phrase[:40]):
                self.assertIn(phrase, SPEC)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("The `exp` hard cases (where EXP-T48's result differs from the correctly rounded value; the "
                      "algorithm wins, SPEC 15.9.3) are 116", readme)
        self.assertNotIn("4,803,045", SPEC + readme)


class DayCountsAsStated(unittest.TestCase):
    """15.9.4 checked independently of both references on dates chosen at the rules' edges."""

    CASES = [
        # (from, to, convention, the exact fraction's numerator over 360 or the stated denominator)
        ("2024-01-30", "2024-01-31", "30/360", 0), ("2024-01-30", "2024-01-31", "30e/360", 0),
        ("2024-01-30", "2024-01-31", "30/360_us", 0), ("2024-01-29", "2024-01-31", "30/360", 2),
        ("2024-01-29", "2024-01-31", "30e/360", 1), ("2024-01-29", "2024-01-31", "30/360_us", 2),
        ("2024-02-29", "2024-03-31", "30/360_us", 30), ("2024-02-29", "2024-03-31", "30/360", 32),
        ("2024-02-29", "2024-03-31", "30e/360", 31), ("2023-02-28", "2024-02-29", "30/360_us", 360),
        ("2023-02-28", "2024-02-29", "30/360", 361), ("2024-02-28", "2024-02-29", "30/360_us", 1),
        ("2024-03-31", "2024-02-29", "30/360_us", 30),  # the order does not matter
        ("2024-01-31", "2024-02-28", "30/360_us", 28), ("2024-01-31", "2024-03-31", "30/360", 60),
    ]

    def test_thirty_360(self):
        for a, b, conv, n in self.CASES:
            with self.subTest((a, b, conv)):
                self.assertEqual(fdecimal.run_case("year_fraction", [a, b, conv]),
                                 str(fdecimal.round_fraction(__import__("fractions").Fraction(n, 360))))

    def test_actual(self):
        from fractions import Fraction as F
        for a, b, conv, f in [("2023-12-31", "2024-01-01", "act/act_isda", F(1, 365)),
                              ("2024-12-31", "2025-01-01", "act/act_isda", F(1, 366)),
                              ("2023-07-01", "2025-07-01", "act/act_isda", F(184, 365) + 1 + F(181, 365)),
                              ("2024-01-01", "2024-03-01", "act/360", F(60, 360)),
                              ("2024-01-01", "2024-03-01", "act/365f", F(60, 365))]:
            with self.subTest((a, b, conv)):
                self.assertEqual(fdecimal.run_case("year_fraction", [a, b, conv]), str(fdecimal.round_fraction(f)))


if __name__ == "__main__":
    unittest.main()
