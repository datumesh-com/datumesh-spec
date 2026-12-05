# SPDX-License-Identifier: Apache-2.0
"""spec-0.7.3, the units, integer, year and month round (CONTRACT-units-year-integer.md; D136 to D141).

Written by the test writer before the reference tools learn the round. What each part needs:

(a) VectorFiles: every vector tools/gen_vectors_0_7_3.py builds is on disk as built, every vector file of the merge
    commit ac64c4b (spec-0.7.2-x with the spec-0.7.2 release) is unchanged, and the counts are pinned. Building the
    formula and formula-eval vectors runs the reference, so these fail until tools/formula.py knows the round.
(b) ReferenceTools: tools/canon.py and tools/formula.py reproduce every new vector's expected result.
(c) Values: the value or code of every formula-eval vector and the code of every invalid formula vector, worked by
    hand and written here, so the reference cannot set its own answers.
(d) Units: units.md's blocks are exactly the rule of units.md 2.5 to 2.7 (727 strings), the strings left out are not
    listed, every new literal lexes as a suffix, and the 96 spellings of the publishing trial (P2, 3 Dec) give 12
    accepted.
(e) Types: the lexical checks of 3.8 and 3.9 and the order of their values, by direct calls.
(f) Durations: date + 7 d and date + 1 wk are the same date (D140), across month, year and leap-day boundaries.
(g) SpecText and Schemas: SPEC.md and units.md state each rule; the schemas know the types.

Choices the contract leaves open, as the vectors take them:

* A bare number next to a year or a month in + or - is E_FORMULA_AMBIGUOUS (the user's answer 2 of 5 Dec, as D39
  refuses -a^b): a year steps by an integer or a number in a (y - 1 a; y - 2000 a is the year 0024), a month by an
  integer or a number in mo (m + 1 mo), and the years between are y - to_year(2000). A step in a or mo must be
  whole (E_FORMULA_DOMAIN at evaluation). Everywhere else (a comparison, min, max, if, otherwise, an argument, the
  return, an at() or last_before() key) a bare literal next to a year is a year, from 1000 to 9999.
* A month has no literal in a body (2024-11 is 2024 - 11); month_of(2024-03-01) writes one.
* Years and months are ordered but have no metric in this revision: at, latest without a bound, first, last,
  scans, and (the user's answer 3 of 5 Dec) last_before and first_after work along them; nearest, within,
  interpolate and any bound are E_FORMULA_METRIC, as along strings.
* integer: + - * of two integers (or an integer and a whole bare literal), unary -, abs, mod, sum, min, max, first,
  last and lookups give integers; floor, ceiling, /, ^ and the rest give a number in 1. An integer result is exact
  and below 10^34 in magnitude (E_FORMULA_RANGE).
* A date or instant plus a number in mo or a is E_FORMULA_UNIT_MISMATCH (the code a date plus hours already has);
  a year plus a number that is neither an integer nor in a (mo included), and a month plus one that is neither an
  integer nor in mo (a included), is E_FORMULA_TYPE.
* In integer, year and month positions of a call, a number token or digit run is read as the type's lexical form
  and fails with its code (2024 in a month position is E_CANON_MONTH); any other value is E_CANON_TYPE.
* convert takes wk in the time group now (exact, 7 d); mass, energy, power and volume groups wait for spec-0.8.
"""

import datetime
import json
import re
import subprocess
import sys
import unittest

import jsonschema
import referencing

from helpers import ROOT, canon

sys.path.insert(0, str(ROOT / "tools"))

SPEC = (ROOT / "SPEC.md").read_text(encoding="utf-8")
UNITS = (ROOT / "units.md").read_text(encoding="utf-8")
FLAT = re.sub(r"\s+", " ", SPEC)
UNITS_FLAT = re.sub(r"\s+", " ", UNITS)
MERGE_COMMIT = "ac64c4b"  # spec-0.7.3's first commit: spec-0.7.2-x (776dffb) with the spec-0.7.2 release merged

try:
    import gen_vectors_0_7_3 as gen  # builds the vectors in memory; the formula ones need the round's reference
    NEW = {v["id"]: v for v in gen.VECTORS}
    BUILD_ERROR = None
except Exception as e:  # noqa: BLE001  (reported by the tests that need the vectors)
    gen, NEW, BUILD_ERROR = None, {}, e

ON_DISK = {v["id"]: {k: x for k, x in v.items() if k != "_file"} for v in canon.load_vectors()
           if v["description"].startswith("spec-0.7.3: ") and not v["id"].startswith("decimal/")}

# ---------------------------------------------------------------------------
# (c) values worked by hand


VALUES = {
    "formula-eval/year-plus-one": ("year", "2025"),  # 2024 + 1 a
    "formula-eval/year-minus-annum": ("year", "0024"),  # 2024 - 2000 a
    "formula-eval/year-plus-integer": ("year", "2000"),  # 2024 + -24
    "formula-eval/year-plus-annum-value": ("year", "2027"),  # 2024 + 3 a
    "invalid/formula-eval-year-half-annum": "E_FORMULA_DOMAIN",  # 2024 + 0.5 a
    "formula-eval/year-difference": ("integer", "24"),
    "formula-eval/year-max": ("year", "2000"),
    "invalid/formula-eval-year-range-low": "E_FORMULA_RANGE",
    "invalid/formula-eval-year-range-high": "E_FORMULA_RANGE",
    "formula-eval/to-year-small": ("year", "0999"),
    "invalid/formula-eval-to-year-zero": "E_FORMULA_RANGE",
    "formula-eval/month-carry": ("month", "2025-01"),
    "formula-eval/month-back": ("month", "2022-12"),
    "formula-eval/month-minus-integer": ("month", "2023-12"),  # 2024-03 - 3
    "formula-eval/month-difference": ("integer", "4"),
    "formula-eval/month-end-leap": ("date", "2024-02-29"),
    "invalid/formula-eval-month-range-high": "E_FORMULA_RANGE",
    "formula-eval/year-of-month": ("year", "0999"),
    "formula-eval/year-end": ("date", "2024-12-31"),
    "formula-eval/integer-of": ("integer", "3"),
    "invalid/formula-eval-integer-of-half": "E_FORMULA_DOMAIN",
    "formula-eval/integer-square-limit": ("integer", "9999999999999999800000000000000001"),  # (10^17 - 1)^2
    "invalid/formula-eval-integer-square-range": "E_FORMULA_RANGE",  # 10^34
    "formula-eval/integer-divided": ("number", "1.5"),
    "formula-eval/integer-as-number": ("number", "4"),
    "formula-eval/integer-mod": ("integer", "2"),
    "formula-eval/date-plus-week": ("date", "2024-03-04"),
    "formula-eval/date-plus-seven-days": ("date", "2024-03-04"),
    "formula-eval/date-minus-two-weeks": ("date", "2024-02-19"),
    "invalid/formula-eval-date-half-week": "E_FORMULA_DOMAIN",
    "invalid/formula-eval-date-half-day": "E_FORMULA_DOMAIN",
    "formula-eval/instant-plus-week": ("instant", "2024-03-04T12:00:00.000000Z"),
    "formula-eval/convert-weeks": ("number", "14"),
    "formula-eval/read-year-step": ("number", "9.5"),  # 910 - 900.5
    "formula-eval/read-year-range": ("number", "2690.75"),  # 900.5 + 910 + 880.25
    "formula-eval/latest-year": ("number", "600"),  # the member of 2026
    "formula-eval/at-year": ("number", "910"),
    "formula-eval/last-before-year": ("number", "880.25"),  # members 2000 2001 2002 2026: at or before 2025 is 2002
    "formula-eval/last-before-year-exact": ("number", "910"),  # 2001 itself
    "formula-eval/first-after-year": ("number", "600"),  # at or after 2003 is 2026
    "invalid/formula-eval-last-before-year-none": "E_FORMULA_ABSENT",  # nothing at or before 1999
    "formula-eval/first-after-month": ("number", "2.9"),  # at or after 2023-12 is 2024-01
    "formula-eval/last-before-month": ("number", "2.2"),  # at or before 2024-06 is 2024-03
    "formula-eval/default-asof-year": ("number", "600"),  # year_of(date_of(2026-03-16...)) = 2026
    "formula-eval/read-integer": ("number", "668000"),  # 83500000 * 0.008
    "formula-eval/read-month-range": ("number", "2.9"),  # max of 2.9 (2024-01) and 2.5 (2024-02)
    "formula-eval/integer-key-last": ("number", "4"),  # n = 10 is last numerically
    "formula-eval/integer-key-range": ("number", "3.5"),  # n = -2 and 3
}

FORMULA_RETURNS = {
    "year-plus-one": {"type": "year"}, "year-minus-year": {"type": "integer"}, "year-minus-annum": {"type": "year"},
    "annum-plus-year": {"type": "year"}, "year-plus-integer": {"type": "year"}, "month-plus-mo": {"type": "month"},
    "last-before-year": {"type": "number", "unit": "Mt"}, "first-after-month": {"type": "number", "unit": "percent"},
    "year-minus-to-year": {"type": "integer"}, "year-compare-literal": {"type": "boolean"},
    "year-max-literal": {"type": "year"}, "year-if-literal": {"type": "year"}, "year-of-date": {"type": "year"},
    "year-of-month": {"type": "year"}, "year-start": {"type": "date"}, "month-plus-integer": {"type": "month"},
    "month-minus-month": {"type": "integer"}, "month-of": {"type": "month"}, "month-end": {"type": "date"},
    "month-literal": {"type": "month"}, "integer-of": {"type": "integer"}, "integer-times-literal": {"type": "integer"},
    "integer-divided": {"type": "number", "unit": "1"}, "integer-per-capita": {"type": "number", "unit": "t"},
    "integer-plus-half": {"type": "number", "unit": "1"}, "integer-return-literal": {"type": "integer"},
    "year-return-literal": {"type": "year"}, "suffix-mt": {"type": "number", "unit": "Mt"},
    "suffix-mt-no-space": {"type": "number", "unit": "Mt"}, "date-plus-week": {"type": "date"},
    "date-plus-seven-days": {"type": "date"}, "instant-plus-week": {"type": "instant"},
    "convert-week": {"type": "number", "unit": "d"}, "read-year-step": {"type": "number", "unit": "Mt"},
    "read-year-literal": {"type": "number", "unit": "Mt"}, "read-year-range": {"type": "number", "unit": "Mt"},
    "read-year-default-asof": {"type": "number", "unit": "Mt"}, "read-integer-return": {"type": "number", "unit": "t"},
    "at-year-key": {"type": "number", "unit": "Mt"},
}

FORMULA_ERRORS = {
    "year-times": "E_FORMULA_TYPE", "year-neg": "E_FORMULA_TYPE", "year-plus-year": "E_FORMULA_TYPE",
    "year-plus-number": "E_FORMULA_TYPE", "year-compare-small": "E_FORMULA_TYPE",
    "month-compare-literal": "E_FORMULA_TYPE",
    "year-plus-bare": "E_FORMULA_AMBIGUOUS", "year-minus-bare-year": "E_FORMULA_AMBIGUOUS",
    "bare-plus-year": "E_FORMULA_AMBIGUOUS", "year-plus-let-bare": "E_FORMULA_AMBIGUOUS",
    "year-plus-fraction": "E_FORMULA_AMBIGUOUS", "month-plus-bare": "E_FORMULA_AMBIGUOUS",
    "month-minus-bare-label": "E_FORMULA_AMBIGUOUS", "read-year-step-bare": "E_FORMULA_AMBIGUOUS",
    "year-plus-mo": "E_FORMULA_TYPE", "month-plus-annum": "E_FORMULA_TYPE",
    "month-of-year": "E_FORMULA_TYPE", "year-start-date": "E_FORMULA_TYPE",
    "integer-unit-mismatch": "E_FORMULA_UNIT_MISMATCH", "integer-return-number": "E_FORMULA_RETURN_TYPE",
    "integer-floor": "E_FORMULA_RETURN_TYPE", "integer-of-kg": "E_FORMULA_UNIT_MISMATCH",
    "date-plus-month": "E_FORMULA_UNIT_MISMATCH", "date-plus-annum": "E_FORMULA_UNIT_MISMATCH",
    "instant-plus-annum": "E_FORMULA_UNIT_MISMATCH", "date-plus-hours": "E_FORMULA_UNIT_MISMATCH",
    "convert-mo": "E_FORMULA_UNIT_MISMATCH", "convert-mass": "E_FORMULA_UNIT_MISMATCH",
    "mt-plus-kt": "E_FORMULA_UNIT_MISMATCH", "suffix-megatesla": "E_FORMULA_UNIT", "suffix-millitonne": "E_FORMULA_UNIT",
    "read-year-small-literal": "E_FORMULA_TYPE", "read-integer-number": "E_FORMULA_TYPE",
    "last-before-year-bound": "E_FORMULA_METRIC", "nearest-year": "E_FORMULA_METRIC",
    "interpolate-month": "E_FORMULA_METRIC", "within-year": "E_FORMULA_METRIC",
}

# The 96 spellings the publishing trial's E_CANON_UNIT messages named ("not a unit listed in units.md"), from
# P2/runs/events.json (3 Dec), most named first. kg, named only as a rate side, is listed already.
TRIAL_96 = [
    "year", "Mt", "yr", "t", "a", "Mt CO2", "megatonne", "MtCO2", "tonne", "tCO2", "Gt", "kt", "g", "Gg", "Tg", "Mt/yr",
    "CO2", "Mg", "Mt/a", "kg/a", "dimensionless", "calendar year", "mt", "million tonne", "t/yr", "Mt/year", "Mt_CO2",
    "Mtco2", "kg CO2", "kg/s", "kg/yr", "million tonnes", "t CO2", "t/a", "t_CO2", "1e9 kg", "Mt CO2/yr", "MtCO2e",
    "million tonnes of CO2 a year", "unitless", "1/a", "1e6 t", "Gkg", "MT", "Mt CO2 per year", "Mt CO2e", "Mt of CO2",
    "MtCO₂", "Mt{CO2}/a", "Tg CO2", "Tg/a", "kg*1e9", "kg/d", "kgCO2", "million tonnes of CO2 per year", "none",
    "ratio", "ton", "tonnes", "%", "1/s", "10^9 kg", "1e6 t/a", "GtCO2", "L", "M t", "Mg CO2", "Mg/a",
    "Mt CO₂", "Mt per year", "Mt(CO2)/a", "Mt/y", "MtCO2 per year", "MtCO2/yr", "Mtonne", "Mtpa", "Pg", "Tg/yr",
    "carbon", "g/s", "gigatonne", "gram", "kg·m", "kt CO2", "ktCO2", "m3", "megagram", "metric tonne",
    "million tonnes CO2 per year", "t of CO2", "teragram", "tonne CO2", "tonnes CO2", "year_", "year_cal", "years",
]
TRIAL_ACCEPTED = {"Mt", "t", "a", "Gt", "kt", "g", "Gg", "Tg", "Mg", "L", "Pg", "m3"}

PREFIXES = "Y Z E P T G M k h da d c m u n p f a z y".split()
ATOMS = "m g s A K mol cd Hz N Pa J W C V F Ohm Wb lm lx Bq Gy Sv kat L".split()


def blocks():
    out = {}
    for kind, body in re.findall(r"```units-([a-z]+)\n(.*?)```", UNITS, re.S):
        out.setdefault(kind, []).extend(body.split())
    return out


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout


def section(start, end):
    a = SPEC.index(start)
    return re.sub(r"\s+", " ", SPEC[a:SPEC.index(end, a + 1)])


class VectorFiles(unittest.TestCase):
    def setUp(self):
        if BUILD_ERROR is not None:
            self.fail(f"tools/gen_vectors_0_7_3.py does not build: {type(BUILD_ERROR).__name__}: {BUILD_ERROR}")

    def test_every_new_vector_is_on_disk_unchanged(self):
        self.assertEqual(set(ON_DISK), set(NEW))
        for id_, vec in NEW.items():
            with self.subTest(id_):
                self.assertEqual(ON_DISK[id_], vec)

    def test_ids_paths_descriptions(self):
        for id_, vec in NEW.items():
            with self.subTest(id_):
                self.assertTrue((ROOT / "vectors" / f"{id_}.json").is_file())
                self.assertEqual(vec["valid"], not id_.startswith("invalid/"))
                self.assertTrue(vec["description"].startswith("spec-0.7.3: "))

    def test_counts(self):
        def count(kind, valid):
            return sum(v["kind"] == kind and v["valid"] == valid for v in NEW.values())
        self.assertEqual(len(NEW), 307)
        self.assertEqual({k: (count(k, True), count(k, False)) for k in
                          ("scalar", "function", "unit", "uri", "slice", "call", "receipt", "formula", "formula-eval")},
                         {"scalar": (12, 27), "function": (60, 38), "unit": (6, 1), "uri": (4, 6), "slice": (3, 2),
                          "call": (6, 11), "receipt": (4, 3), "formula": (39, 37), "formula-eval": (38, 10)})



class Additive(unittest.TestCase):
    def test_old_vectors_unchanged(self):
        """No vector file of the merge commit changes or goes; vectors/ gains files only."""
        changed = git("diff", "--name-only", "--diff-filter=MDR", MERGE_COMMIT, "--", "vectors").split()
        self.assertEqual(changed, [])


class ReferenceTools(unittest.TestCase):
    def test_every_new_vector(self):
        self.assertTrue(NEW, f"the vectors do not build: {BUILD_ERROR}")
        for id_, vec in NEW.items():
            with self.subTest(id_):
                try:
                    problems = canon.check_vector(vec)
                except Exception as e:  # noqa: BLE001
                    problems = [f"{type(e).__name__}: {e}"]
                self.assertEqual(problems, [])

    def test_on_disk_vectors_pass(self):
        """The vectors as written pass the reference (independently of the generator)."""
        self.assertTrue(ON_DISK)
        for id_, vec in ON_DISK.items():
            with self.subTest(id_):
                self.assertEqual(canon.check_vector(vec), [])


class Values(unittest.TestCase):
    def test_formula_eval_values_by_hand(self):
        evals = {i: v for i, v in ON_DISK.items() if v["kind"] == "formula-eval"}
        self.assertEqual(set(evals), set(VALUES))
        for id_, want in VALUES.items():
            with self.subTest(id_):
                vec = evals[id_]
                if isinstance(want, str):
                    self.assertEqual(vec.get("error"), want)
                else:
                    self.assertEqual(vec["value"], {"type": want[0], "value": want[1]})

    def test_formula_returns_and_codes_by_hand(self):
        formulas = {i: v for i, v in ON_DISK.items() if v["kind"] == "formula"}
        self.assertEqual({i.split("/")[1] for i in formulas if i.startswith("formula/")}, set(FORMULA_RETURNS))
        self.assertEqual({i[len("invalid/formula-"):] for i in formulas if i.startswith("invalid/")},
                         set(FORMULA_ERRORS))
        for slug, ret in FORMULA_RETURNS.items():
            with self.subTest(slug):
                self.assertEqual(formulas[f"formula/{slug}"]["returns"], ret)
        for slug, code in FORMULA_ERRORS.items():
            with self.subTest(slug):
                self.assertEqual(formulas[f"invalid/formula-{slug}"]["error"], code)

    def test_default_asof_year_in_the_ast(self):
        vec = ON_DISK["formula/read-year-default-asof"]
        self.assertIn("year: year_of(date_of(asof()))", vec["body"])
        self.assertTrue(vec["asof_dependent"])

    def test_step_function_named_in_the_error(self):
        import formula
        for body in ("d + 1 mo", "d - 2 a"):
            with self.subTest(body):
                with self.assertRaises(formula.FormulaError) as cm:
                    formula.compile(body, {"functions": {}, "name": "calc.example.net/f", "signature": {
                        "args": {"d": {"type": "date", "valid": True}}, "order": ["d"], "returns": "date"}})
                self.assertEqual(cm.exception.code, "E_FORMULA_UNIT_MISMATCH")
                self.assertIn("add_months", str(cm.exception))
                self.assertIn('step(date, "1M")', str(cm.exception))


    def test_bare_number_next_to_a_period_is_ambiguous(self):
        """The user's answer 2 of 5 Dec (D138, D139): the message says what to write instead."""
        import formula
        cases = [("y - 2000", "year", ("y - 1 a", "to_year(2000)")), ("1 + y", "year", ("y - 1 a", "to_year(2000)")),
                 ("m + 1", "month", ("m - 1 mo", "month_of(2024-03-01)"))]
        for body, kind, hints in cases:
            with self.subTest(body):
                name = body.replace("1 + ", "").split()[0]
                with self.assertRaises(formula.FormulaError) as cm:
                    formula.compile(body, {"functions": {}, "name": "calc.example.net/f", "signature": {
                        "args": {name: {"type": kind, "valid": True}}, "order": [name], "returns": kind}})
                self.assertEqual(cm.exception.code, "E_FORMULA_AMBIGUOUS")
                self.assertIn(f"next to a {kind} is ambiguous", str(cm.exception))
                for hint in hints:
                    self.assertIn(hint, str(cm.exception))

    def test_no_bound_along_a_period(self):
        import formula
        with self.assertRaises(formula.FormulaError) as cm:
            formula.compile("last_before(stats.example.org/co2(country: c, year: *), 2001, 1 a)",
                            gen.formula_env(gen.sig({"c": gen.A("string")}, gen.MT)))
        self.assertEqual(cm.exception.code, "E_FORMULA_METRIC")
        self.assertIn("ordered but have no metric", str(cm.exception))


class Units(unittest.TestCase):
    def test_blocks_are_the_rule(self):
        b = blocks()
        product = [p + a for a in ATOMS for p in [""] + PREFIXES]
        self.assertEqual(len(product), 504)
        self.assertEqual(len(set(product)), 504, "two prefixed atoms spell one string")
        self.assertEqual(sorted(b["si"]), sorted(set(product) - set(b["physical"])))
        self.assertEqual(len(b["si"]), 492)
        self.assertEqual(b["tonne"], ["t", "kt", "Mt", "Gt"])
        self.assertEqual(b["time"], ["wk", "mo", "a"])
        self.assertEqual(b["fixed"], ["m2", "km2", "m3", "ha", "Wh", "MWh", "GWh", "TWh", "PWh"])
        self.assertEqual(b["ratio"], ["percent", "permille", "bp", "1", "count", "shares", "pure", "ppm", "ppb"])

    def test_727_distinct(self):
        everything = [u for items in blocks().values() for u in items]
        self.assertEqual(len(everything), 727)
        self.assertEqual(len(set(everything)), 727)
        self.assertEqual(set(everything), set().union(*canon.UNITS.values()))

    def test_old_units_unchanged(self):
        old = git("show", f"{MERGE_COMMIT}:units.md")
        for kind, body in re.findall(r"```units-([a-z]+)\n(.*?)```", old, re.S):
            for u in body.split():
                with self.subTest(u):
                    self.assertTrue(canon.is_unit_literal(u))

    def test_left_out(self):
        for u in ("MT", "mt", "ct", "T", "kT", "S", "mS", "H", "l", "mol/s", "a_j", "a_t", "a_g", "mo_j", "mo_g", "ppt",
                  "Cel", "%", "kW.h", "[ppm]", "har", "Mt{CO2}", "eV", "Gkg", "Mkg", "ka", "Mwk", "kmo", "µm"):
            with self.subTest(u):
                self.assertFalse(canon.is_unit_literal(u))

    def test_trial_spellings(self):
        self.assertEqual(len(TRIAL_96), 96)
        self.assertEqual(len(set(TRIAL_96)), 96)
        accepted = {u for u in TRIAL_96 if canon.is_unit_literal(u)}
        self.assertEqual(accepted, TRIAL_ACCEPTED)
        self.assertTrue(canon.is_unit_literal("kg"))  # the one rate-side spelling (listed since spec-0.2.0)

    def test_new_literals_are_suffixes(self):
        import formula
        for u in ("Mt", "t", "a", "wk", "mo", "ha", "TWh", "ppm", "um", "daL", "Ohm"):
            with self.subTest(u):
                toks = formula.tokenize(f"5 {u}")
                self.assertEqual([(t.kind, t.unit) for t in toks if t.kind == "NUM"], [("NUM", u)])
        keywords = {"if", "then", "else", "let", "in", "and", "or", "not", "true", "false"}
        self.assertFalse(keywords & set().union(*canon.UNITS.values()))

    def test_period_keys_stay_reserved(self):
        import formula
        with self.assertRaises(formula.FormulaError) as cm:
            formula.compile("1M", {"functions": {}, "name": "calc.example.net/f",
                                   "signature": {"args": {}, "order": [], "returns": {"type": "number", "unit": "1"}}})
        self.assertEqual(cm.exception.code, "E_FORMULA_RESERVED")


class Types(unittest.TestCase):
    def check(self, type_, value):
        try:
            canon.check_lexical(type_, value, "$")
            return None
        except canon.DatumeshError as e:
            return e.code

    def test_types(self):
        self.assertEqual(set(canon.TYPES), {"blob", "boolean", "date", "instant", "number", "string", "integer", "year",
                                            "month"})
        self.assertEqual(set(canon.VALID_TIME_TYPES), {"date", "instant", "string", "year", "month"})
        for code in ("E_CANON_INTEGER", "E_CANON_YEAR", "E_CANON_MONTH"):
            self.assertIn(code, canon.ERROR_CODES)
            self.assertIn(code, canon.URI_CODES)

    def test_integer(self):
        for v in ("0", "7", "-7", "10", "-" + "9" * 127):
            self.assertIsNone(self.check("integer", v), v)
        for v in ("007", "-0", "1.0", "+1", "1e3", "", " 1", "1 ", "0x10", "١"):
            self.assertEqual(self.check("integer", v), "E_CANON_INTEGER", v)
        self.assertEqual(self.check("integer", "1" * 129), "E_CANON_LIMIT")

    def test_year(self):
        for v in ("0001", "0999", "1999", "9999"):
            self.assertIsNone(self.check("year", v), v)
        for v in ("0000", "999", "10000", "+999", "2024-01", "2024.0", "", "２０２４"):
            self.assertEqual(self.check("year", v), "E_CANON_YEAR", v)

    def test_month(self):
        for v in ("0001-01", "2024-12", "9999-12"):
            self.assertIsNone(self.check("month", v), v)
        for v in ("0000-01", "2024-00", "2024-13", "2024-1", "24-01", "2024/01", "2024-01-01", "202401", ""):
            self.assertEqual(self.check("month", v), "E_CANON_MONTH", v)

    def test_order(self):
        self.assertLess(canon.type_key("integer", "-10"), canon.type_key("integer", "3"))
        self.assertLess(canon.type_key("integer", "3"), canon.type_key("integer", "10"))
        self.assertLess(canon.type_key("year", "0999"), canon.type_key("year", "1000"))
        self.assertLess(canon.type_key("month", "2024-09"), canon.type_key("month", "2024-10"))


class Durations(unittest.TestCase):
    def evaluate(self, body, date):
        import formula
        env = {"functions": {}}
        sig = {"args": {"d": {"type": "date", "valid": True}}, "order": ["d"], "returns": "date"}
        desc = formula.define("calc.example.net/f", sig, body, env)
        world = formula.World({"calc.example.net/f": {"descriptor": desc, "bound": formula.KEY_FROM}})
        return world.get("calc.example.net/f", {"d": {"type": "date", "value": date}},
                         "2026-01-01T00:00:00.000000Z").value[1]

    def test_week_is_seven_days(self):
        for date in ("2024-02-26", "2024-12-28", "2023-02-22", "0001-01-01", "9999-12-24"):
            want = (datetime.date.fromisoformat(date) + datetime.timedelta(days=7)).isoformat()
            with self.subTest(date):
                self.assertEqual(self.evaluate("d + 7 d", date), want)
                self.assertEqual(self.evaluate("d + 1 wk", date), want)
                self.assertEqual(self.evaluate("d + 7", date), want)

    def test_weeks_back(self):
        self.assertEqual(self.evaluate("d - 3 wk", "2024-03-01"), "2024-02-09")


class SpecText(unittest.TestCase):
    def test_types_in_section_3(self):
        self.assertIn("There are exactly nine types", SPEC)
        for row in ("| `integer` | string | `-?(0\\|[1-9][0-9]*)`, not `-0` | `\"42\"` | `E_CANON_INTEGER` |",
                    "| `year` | string | `YYYY` | `\"2024\"` | `E_CANON_YEAR` |",
                    "| `month` | string | `YYYY-MM` | `\"2024-03\"` | `E_CANON_MONTH` |"):
            self.assertIn(row, SPEC)
        for heading in ("### 3.8 Integers", "### 3.9 Years and months"):
            self.assertRegex(SPEC, f"(?m)^{re.escape(heading)}$")

    def test_codes(self):
        for code in ("E_CANON_INTEGER", "E_CANON_YEAR", "E_CANON_MONTH"):
            self.assertRegex(SPEC, rf"(?m)^\| `{code}` \| 3 \|")

    def test_descriptors(self):
        sec7 = section("## 7. Function descriptors", "### 7.1 Units")
        for phrase in ("or since `spec-0.7.3` a `year` or `month` (`E_CANON_TYPE`; an `integer` is never valid time)",
                       "`year_of(date_of(asof()))` for a year and `month_of(date_of(asof()))` for a month",
                       "the bare names `\"integer\"`, `\"year\"` and `\"month\"` are type names here: none takes a unit",
                       "since `spec-0.7.3` `integer`, `year` and `month` arguments, a range"):
            self.assertIn(phrase, sec7)

    def test_calls(self):
        self.assertIn("in a `month` position `2024-03` is a month and `2024-3`, `2024-13` and `2024` are "
                      "`E_CANON_MONTH`", FLAT)

    def test_durations(self):
        self.assertIn("`date + 7 d` and `date + 1 wk` are both the date seven calendar days later (D140)", FLAT)
        self.assertIn("**`mo` and `a` never move a date or an instant**", FLAT)
        self.assertIn('the step function `step(date, "1M")` that `spec-0.8` plans', FLAT)

    def test_formulas(self):
        for phrase in ("**An integer is a number in `1`**",
                       "**A bare number next to a year or a month in `+` or `-` is `E_FORMULA_AMBIGUOUS`**",
                       "`y - 2000 a` is the year `0024` when `y` is 2024", "write `y - to_year(2000)`",
                       "`m + 1 mo`", "`last_before` and `first_after` work along them",
                       "A month has no literal in a body", "| `integer(x)` |", "| `to_year(n)` |", "| `year_of(x)` |",
                       "| `year_start(y)`, `year_end(y)` |", "| `month_of(date)` |",
                       "| `month_start(m)`, `month_end(m)` |"):
            self.assertIn(phrase, FLAT)

    def test_files_host_time(self):
        sec = section("### 9.10 Hosts of plain files", "## 10. Verification")
        self.assertIn("**What a reader can conclude about time** (informative; since `spec-0.7.3`, D141)", sec)
        self.assertIn("**stated by the publisher**", sec)
        self.assertIn("the record's own segment format", sec)

    def test_decisions(self):
        for n in range(136, 143):
            self.assertRegex(SPEC, rf"(?m)^\| D{n} \|")
        self.assertRegex(SPEC, r"(?m)^\| D134 \| 9\.10, hosts of plain files, is \*\*provisional\*\*")
        self.assertRegex(SPEC, r"(?m)^\| D135 \| The dialect's arithmetic stated")
        self.assertRegex(SPEC, r"(?m)^\| D142 \| 8\.3 corrected")

    def test_receipt_hash_correction(self):
        """CONTRACT-lean-cells.md 7, 8.3 (D142): the rotation sentence replaced, text only."""
        sec = section("### 8.3 Receipt hash and signature", "### 8.4 Lineage")
        self.assertIn("The payload includes `computed_by`, so signing with another key changes the hash. Ed25519 is "
                      "deterministic: signing the same payload with the same key again gives the same bytes.", sec)
        self.assertNotIn("rotated key", sec)

    def test_changes(self):
        entry = section("### spec-0.7.3", "### spec-0.7.2")
        for phrase in ("One release for two rounds", "**Units, integers, years and months** (D136 to D141)",
                       "510 new literals, 727 in all", "8.3 corrected (D142)", "`vectors/` gains files only (written by "
                       "`tools/gen_vectors_0_7_3.py`)"):
            self.assertIn(phrase, entry)
        self.assertRegex(SPEC, r"(?m)^Status: draft, revision `spec-0\.7\.2`\.")  # the release bumps it

    def test_units_md(self):
        for heading in ("### 2.5 SI units with prefixes", "### 2.6 Tonnes, time, areas, volumes and energy",
                        "### 2.7 Not listed"):
            self.assertRegex(UNITS, f"(?m)^{re.escape(heading)}$")
        for phrase in ("Status: part of `spec-0.7.3`", "**A calendar year is not a number in `a`.**",
                       "Parts per trillion are not listed", "- `spec-0.7.3`: the SI units with UCUM's 20 prefixes"):
            self.assertIn(phrase, UNITS_FLAT)


def validator(name):
    registry = referencing.Registry().with_resources(
        (p.name, referencing.Resource.from_contents(json.loads(p.read_text(encoding="utf-8"))))
        for p in (ROOT / "schemas").glob("*.json"))
    schema = json.loads((ROOT / "schemas" / name).read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(schema, registry=registry)


class Schemas(unittest.TestCase):
    def test_type_enum(self):
        defs = json.loads((ROOT / "schemas" / "defs.schema.json").read_text(encoding="utf-8"))["$defs"]
        self.assertEqual(set(defs["type"]["enum"]), set(canon.TYPES))

    def test_function_schema(self):
        v = validator("function.schema.json")
        for vec in ON_DISK.values():
            if vec["kind"] == "function" and vec["valid"]:
                with self.subTest(vec["id"]):
                    self.assertEqual(list(v.iter_errors(json.loads(vec["input"]))), [])

    def test_vector_schema(self):
        v = validator("vector.schema.json")
        for vec in ON_DISK.values():
            with self.subTest(vec["id"]):
                self.assertEqual([e.message for e in v.iter_errors(vec)], [])


if __name__ == "__main__":
    unittest.main()
