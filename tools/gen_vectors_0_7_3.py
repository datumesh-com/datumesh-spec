#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spec-0.7.3 vectors of the units, integer, year and month round (SPEC.md section 11 vector format), tests first.

CONTRACT-units-year-integer.md: the unit list of units.md 2.3 and 2.5 to 2.7 (D136), the types integer, year and
month (3.8, 3.9; D137 to D139) in scalars, URIs, calls, slice objects, descriptors, receipts and unit resolution,
their formulas (15.7, 15.8, 15.10, 15.13), and the durations of 15.10 (D140).

Every expected output of the kinds scalar, uri, slice, function, unit, call and receipt is stated here by hand:
canonical bytes and hashes come from the pure helpers of canon.py (JCS, SHA-256, the receipt payload and
signature), and every code, URI and resolved unit is written out. The outputs of the kinds formula and formula-eval
(the canonical AST, its hash, the body, the fuel and the computed receipt) are taken from the reference
(tools/formula.py) when the vectors are built; their values and codes are pinned again by hand in
tests/test_spec_0_7_3.py (VALUES), so a reference that computes a wrong value fails there.

Stored receipts are signed with the formula test keys of tools/formula.py (stats.example.org), receipt vectors with
the vector keys of tools/gen_vectors.py (rates-2020). Files written under vectors/: new ones only.

    python3 tools/gen_vectors_0_7_3.py            # write the vectors
    python3 -c "import gen_vectors_0_7_3"         # (from tools/) build them in memory: VECTORS
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))
import canon  # noqa: E402
import gen_vectors as gv  # noqa: E402  (the fixtures and keys; its main() is not run)

OUT = ROOT / "vectors"
VECTORS = []
PREFIX = "spec-0.7.3: "
text = gv.text
sha = canon.sha256_hex
S, N, D = gv.S, gv.N, gv.D


def add(id_, kind, description, input=None, error=None, **extra):
    vec = {"id": id_, "kind": kind, "description": PREFIX + description, "valid": error is None}
    if input is not None:
        vec["input"] = input
    vec.update(extra)
    if error is not None:
        vec["error"] = error
    VECTORS.append(vec)


def jcs_text(obj):
    return canon.jcs(obj).decode()


def INT(v):
    return {"type": "integer", "value": v}


def YEAR(v):
    return {"type": "year", "value": v}


def MONTH(v):
    return {"type": "month", "value": v}


# ---------------------------------------------------------------------------
# Typed scalars (3.8, 3.9)

def scalar(slug, obj, why, error=None):
    if error is None:
        add(f"scalar/{slug}", "scalar", why, text(obj), canonical=jcs_text(obj), sha256=sha(canon.jcs(obj)))
    else:
        add(f"invalid/scalar-{slug}", "scalar", why, text(obj), error)


for slug, obj, why in [
    ("integer-zero", INT("0"), "An integer (3.8): zero is 0."),
    ("integer-positive", INT("42"), "An integer: a whole number written as a number without a fraction."),
    ("integer-negative", INT("-7"), "An integer may be negative."),
    ("integer-128", INT("-" + "9" * 127), "An integer of 128 characters, sign included, is at the limit."),
    ("integer-population", INT("8300000000"), "A counting number above 2^32 (a population) is an integer."),
    ("year", YEAR("2024"), "A year (3.9): four digits."),
    ("year-first", YEAR("0001"), "The first year of the calendar is 0001."),
    ("year-last", YEAR("9999"), "The last year is 9999."),
    ("year-leading-zero", YEAR("0999"), "A year below 1000 keeps its leading zero: 0999."),
    ("month", MONTH("2024-03"), "A month (3.9): YYYY-MM."),
    ("month-first", MONTH("0001-01"), "The first month of the calendar."),
    ("month-last", MONTH("9999-12"), "The last month of the calendar."),
]:
    scalar(slug, obj, why)

for slug, obj, error, why in [
    ("integer-leading-zero", INT("007"), "E_CANON_INTEGER", "Leading zeros are not an integer's form."),
    ("integer-minus-zero", INT("-0"), "E_CANON_INTEGER", "-0 is rejected, as for numbers."),
    ("integer-fraction", INT("1.0"), "E_CANON_INTEGER", "An integer has no fraction, not even .0."),
    ("integer-half", INT("1.5"), "E_CANON_INTEGER", "1.5 is a number, not an integer."),
    ("integer-plus", INT("+1"), "E_CANON_INTEGER", "No plus sign."),
    ("integer-exponent", INT("1e3"), "E_CANON_INTEGER", "No exponent."),
    ("integer-empty", INT(""), "E_CANON_INTEGER", "The empty string is not an integer."),
    ("integer-space", INT(" 1"), "E_CANON_INTEGER", "No whitespace."),
    ("integer-129", INT("-1" + "0" * 127), "E_CANON_LIMIT", "129 characters: over the 128-character limit, "
     "checked after the form."),
    ("integer-json-number", {"type": "integer", "value": 42}, "E_SCHEMA", "A typed scalar's value is a JSON string: "
     "a JSON number is E_SCHEMA."),
    ("integer-boolean", {"type": "integer", "value": True}, "E_CANON_TYPE", "A boolean for an integer is E_CANON_TYPE."),
    ("year-two-digits", YEAR("24"), "E_CANON_YEAR", "A year is four digits."),
    ("year-five-digits", YEAR("02024"), "E_CANON_YEAR", "Five digits are not a year."),
    ("year-plus", YEAR("+2024"), "E_CANON_YEAR", "No sign."),
    ("year-zero", YEAR("0000"), "E_CANON_YEAR", "Year 0000 is outside 0001 to 9999."),
    ("year-month", YEAR("2024-01"), "E_CANON_YEAR", "A month is not a year."),
    ("year-fraction", YEAR("2024.0"), "E_CANON_YEAR", "A year is not a number."),
    ("year-empty", YEAR(""), "E_CANON_YEAR", "The empty string is not a year."),
    ("month-one-digit", MONTH("2024-3"), "E_CANON_MONTH", "Two-digit month."),
    ("month-thirteen", MONTH("2024-13"), "E_CANON_MONTH", "Months run from 01 to 12."),
    ("month-zero", MONTH("2024-00"), "E_CANON_MONTH", "Month 00 does not exist."),
    ("month-year-zero", MONTH("0000-01"), "E_CANON_MONTH", "Year 0000 is outside the calendar."),
    ("month-date", MONTH("2024-03-01"), "E_CANON_MONTH", "A date is not a month."),
    ("month-compact", MONTH("202403"), "E_CANON_MONTH", "The hyphen is required."),
    ("month-trailing-space", MONTH("2024-03 "), "E_CANON_MONTH", "No whitespace."),
    ("type-int", {"type": "int", "value": "3"}, "E_CANON_TYPE", "The type is integer; int is no type name."),
    ("type-gyear", {"type": "gyear", "value": "2024"}, "E_CANON_TYPE", "The type is year; gyear is no type name."),
]:
    scalar(slug, obj, why, error)

# ---------------------------------------------------------------------------
# Descriptors (7, 7.1): types and units


def stored(args, returns, order=None):
    sig = {"args": args, "returns": returns}
    if order is not None:
        sig["order"] = order
    return {"code": {"body": "", "lang": "stored"}, "inputs": [], "signature": sig}


SARG = {"type": "string", "valid": False}
DARG = {"type": "date", "valid": True}
YVALID = {"type": "year", "valid": True}
MVALID = {"type": "month", "valid": True}
IARG = {"type": "integer", "valid": False}


def NUM(unit):
    return {"type": "number", "unit": unit}


def function_vector(slug, why, desc, error=None):
    if error is None:
        add(f"function/{slug}", "function", why, text(desc), canonical=jcs_text(desc), sha256=sha(canon.jcs(desc)))
    else:
        add(f"invalid/function-{slug}", "function", why, text(desc), error)


CO2_DESC = stored({"country": SARG, "year": YVALID}, NUM("Mt"), ["country", "year"])

for slug, desc, why in [
    ("co2-year-mt", CO2_DESC, "The publishing trial's function as it should be: co2(country, year: year valid) "
     "-> number in Mt. No unit hunt and no scaling."),
    ("year-default-asof", stored({"country": SARG, "year": {"type": "year", "valid": True, "default": "asof"}},
                                 NUM("Mt")), "A year valid-time argument may take the asof default (7)."),
    ("month-valid", stored({"month": MVALID, "series": SARG}, NUM("percent")), "A month valid-time argument."),
    ("month-default-asof", stored({"month": {"type": "month", "valid": True, "default": "asof"}, "series": SARG},
                                  NUM("percent")), "A month valid-time argument with the asof default."),
    ("integer-argument", stored({"n": IARG}, NUM("1")), "An integer argument has no unit."),
    ("returns-integer", stored({"country": SARG, "year": YVALID}, "integer"),
     "A counting number returned as an integer: the bare type name, no unit."),
    ("returns-year", stored({"country": SARG}, "year"), "A function may return a year."),
    ("returns-month", stored({"series": SARG}, "month"), "A function may return a month."),
    ("integer-literal-default", stored({"n": {"type": "integer", "valid": False, "default": "-3"}}, NUM("1")),
     "A literal default of an integer is its lexical form (7)."),
    ("year-literal-default", stored({"y": {"type": "year", "valid": True, "default": "2024"}}, NUM("1")),
     "A literal default of a year."),
    ("month-literal-default", stored({"m": {"type": "month", "valid": True, "default": "2024-03"}}, NUM("1")),
     "A literal default of a month."),
    ("year-extent-list", stored({"y": {"type": "year", "valid": True, "extent": ["2022", "2023", "2024"]}},
                                NUM("1")), "An extent of years, ascending."),
    ("year-extent-range", stored({"y": {"type": "year", "valid": True, "extent": {"hi": "2024", "lo": "2000"}}},
                                 NUM("1")), "A range extent of years (7)."),
    ("month-extent-range", stored({"m": {"type": "month", "valid": True,
                                         "extent": {"hi": "2024-12", "lo": "2024-01"}}}, NUM("1")),
     "A range extent of months."),
    ("integer-extent-range", stored({"n": {"type": "integer", "valid": False, "extent": {"hi": "10", "lo": "-10"}}},
                                    NUM("1")), "A range extent of integers."),
    ("integer-extent-list", stored({"n": {"type": "integer", "valid": False, "extent": ["-2", "3", "10"]}}, NUM("1")),
     "An integer extent is ascending numerically: -2, 3, 10."),
]:
    function_vector(slug, why, desc)

for slug, desc, error, why in [
    ("integer-unit", stored({"n": {"type": "integer", "unit": "count", "valid": False}}, NUM("1")), "E_CANON_UNIT",
     "An integer takes no unit (3.8): unit on it is E_CANON_UNIT."),
    ("year-unit", stored({"y": {"type": "year", "unit": "a", "valid": True}}, NUM("1")), "E_CANON_UNIT",
     "A year has no unit: a calendar year is not a number in a."),
    ("month-unit", stored({"m": {"type": "month", "unit": "mo", "valid": True}}, NUM("1")), "E_CANON_UNIT",
     "A month has no unit."),
    ("integer-valid", stored({"n": {"type": "integer", "valid": True}}, NUM("1")), "E_CANON_TYPE",
     "An integer is never a valid-time argument."),
    ("integer-default-asof", stored({"n": {"type": "integer", "valid": False, "default": "asof"}}, NUM("1")),
     "E_CANON_TYPE", "The asof default is for a date, instant, year or month valid-time argument."),
    ("year-default-asof-not-valid", stored({"y": {"type": "year", "valid": False, "default": "asof"}}, NUM("1")),
     "E_CANON_TYPE", "The asof default needs a valid-time year."),
    ("returns-integer-object", stored({"n": IARG}, {"type": "integer", "unit": "1"}), "E_CANON_UNIT",
     "An integer is returned as the bare name integer: only a number return is an object."),
    ("year-extent-unordered", stored({"y": {"type": "year", "valid": True, "extent": ["2024", "2023"]}}, NUM("1")),
     "E_CANON_SET", "Extent values are strictly ascending."),
    ("year-extent-range-reversed", stored({"y": {"type": "year", "valid": True,
                                                 "extent": {"hi": "2000", "lo": "2024"}}}, NUM("1")),
     "E_CANON_SET", "A range extent has lo <= hi."),
    ("year-extent-bad-end", stored({"y": {"type": "year", "valid": True, "extent": {"hi": "24", "lo": "2000"}}},
                                   NUM("1")), "E_CANON_YEAR", "A range extent's ends are years."),
    ("integer-extent-unordered", stored({"n": {"type": "integer", "valid": False, "extent": ["10", "3"]}}, NUM("1")),
     "E_CANON_SET", "Integers are ordered numerically: 10 before 3 is out of order."),
    ("month-extent-bad", stored({"m": {"type": "month", "valid": True, "extent": ["2024-13"]}}, NUM("1")),
     "E_CANON_MONTH", "Extent values are months."),
    ("year-literal-default-bad", stored({"y": {"type": "year", "valid": True, "default": "24"}}, NUM("1")),
     "E_SCHEMA", "A literal default that is not a year is E_SCHEMA at define (7)."),
    ("type-year-classes", stored({"y": {"type": "year", "valid": True, "classes": ["iso.example.org/period"]}},
                                 NUM("1")), "E_CANON_TYPE", "classes is for string arguments only."),
]:
    function_vector(slug, why, desc, error)

# The units of units.md 2.3, 2.5 and 2.6 (D136), each accepted as the unit of a return.
for slug, unit in [
    ("megatonne", "Mt"), ("tonne", "t"), ("kilotonne", "kt"), ("gigatonne", "Gt"), ("teragram", "Tg"),
    ("gigagram", "Gg"), ("megagram", "Mg"), ("petagram", "Pg"), ("gram", "g"), ("milligram", "mg"),
    ("annum", "a"), ("month", "mo"), ("week", "wk"), ("hectare", "ha"), ("square-metre", "m2"),
    ("square-kilometre", "km2"), ("cubic-metre", "m3"), ("litre", "L"), ("millilitre", "mL"), ("watt-hour", "Wh"),
    ("megawatt-hour", "MWh"), ("gigawatt-hour", "GWh"), ("terawatt-hour", "TWh"), ("petawatt-hour", "PWh"),
    ("kilojoule", "kJ"), ("gigajoule", "GJ"), ("megawatt", "MW"), ("milliwatt", "mW"), ("gigawatt", "GW"),
    ("kilopascal", "kPa"), ("hertz", "Hz"), ("kilohertz", "kHz"), ("ohm", "Ohm"), ("kilohm", "kOhm"),
    ("micrometre", "um"), ("microsecond", "us"), ("nanometre", "nm"), ("decalitre", "daL"), ("decametre", "dam"),
    ("becquerel", "Bq"), ("millisievert", "mSv"), ("katal", "kat"), ("parts-per-million", "ppm"),
    ("parts-per-billion", "ppb"),
]:
    function_vector(f"unit-{slug}", f"`{unit}` is a listed unit (units.md, spec-0.7.3).",
                    stored({"country": SARG, "year": YVALID}, NUM(unit)))

# Spellings left out (units.md 2.7) and spellings the publishing trial tried: E_CANON_UNIT.
for slug, unit, why in [
    ("megatesla", "MT", "MT is a megatesla in UCUM's case-sensitive form; tesla is not listed, so the megatonne's "
     "common wrong spelling fails."),
    ("millitonne", "mt", "mt is a millitonne in UCUM: not listed (the tonne takes only k, M, G)."),
    ("tesla", "T", "tesla is not listed."),
    ("siemens", "S", "siemens is not listed (it differs from s only in case)."),
    ("henry", "H", "henry is not listed (it differs from h only in case)."),
    ("lowercase-litre", "l", "the lowercase litre is not listed: L."),
    ("ppt", "ppt", "ppt has two meanings and is not listed."),
    ("julian-year", "a_j", "a is UCUM's a_j: one spelling per meaning."),
    ("giga-kilogram", "Gkg", "No prefix goes on kg: Tg."),
    ("mega-kilogram", "Mkg", "No prefix goes on kg: Gg."),
    ("substance-space", "Mt CO2", "A substance belongs in the label, not the unit."),
    ("substance", "MtCO2", "A substance belongs in the label, not the unit."),
    ("annotation", "Mt{CO2}", "UCUM annotations are not listed."),
    ("kg-per-annum", "kg/a", "No unit grammar: a rate of physical units is planned for spec-0.8."),
    ("mt-per-yr", "Mt/yr", "An annual series takes the amount's unit, Mt: the year is the key."),
    ("year-word", "year", "A calendar year is the type year, not a unit."),
    ("yr", "yr", "yr is not a unit: a is the year of time."),
    ("tonne-word", "tonne", "Names are not units: t."),
    ("ucum-celsius", "Cel", "UCUM's Celsius: the list has degC."),
    ("percent-sign", "%", "The list has percent."),
    ("ucum-kwh", "kW.h", "UCUM's spelling: the list has kWh."),
    ("ucum-hectare", "har", "UCUM's hectare: the list has ha."),
    ("micro-sign", "\u00b5m", "Micro is u in ASCII: um."),
    ("dimensionless", "dimensionless", "1, or the type integer for a count."),
]:
    function_vector(f"unit-left-out-{slug}", why, stored({"country": SARG, "year": YVALID}, NUM(unit)), "E_CANON_UNIT")

# ---------------------------------------------------------------------------
# Unit resolution (units.md 3): non-number returns have no unit; a whole-unit argument may hold a new literal.

REPORTED = stored({"concept": SARG, "date": DARG, "unit": SARG}, NUM({"arg": "unit"}))


def cell_of(desc, ns, fn, args):
    return {"args": args, "fn": fn, "fn_hash": canon.function_hash(desc), "ns": ns}


def unit_input(desc, cell):
    return text({"cell": cell, "descriptor": desc})


def reported(unit):
    return cell_of(REPORTED, "data.example.org", "reported",
                   {"concept": S("Emissions"), "date": D("2025-12-31"), "unit": S(unit)})


for slug, value in (("mt", "Mt"), ("twh", "TWh"), ("ppm", "ppm"), ("ha", "ha")):
    add(f"unit/arg-unit-{slug}", "unit", f"A whole-unit argument may hold the new literal `{value}`.",
        unit_input(REPORTED, reported(value)), unit=value)
add("invalid/unit-arg-unit-kg-per-a", "unit", "`kg/a` is still no unit: a rate's sides are currencies (or shares).",
    unit_input(REPORTED, reported("kg/a")), "E_CANON_UNIT")
add("unit/literal-mt", "unit", "A literal `Mt` resolves to itself.",
    unit_input(CO2_DESC, cell_of(CO2_DESC, "stats.example.org", "co2", {"country": S("DEU"), "year": YEAR("2024")})),
    unit="Mt")
COUNT_DESC = stored({"country": SARG, "year": YVALID}, "integer", ["country", "year"])
add("unit/returns-integer", "unit", "A function that returns an integer has no unit: null.",
    unit_input(COUNT_DESC, cell_of(COUNT_DESC, "stats.example.org", "population",
                                   {"country": S("DEU"), "year": YEAR("2024")})), unit=None)

# ---------------------------------------------------------------------------
# URIs (5.2, 5.4)

URI_SIG = {"args": {"country": SARG, "n": IARG, "year": YVALID}, "returns": NUM("Mt")}
MONTH_SIG = {"args": {"month": MVALID, "series": SARG}, "returns": NUM("percent")}


def uri_vector(slug, why, uri, signature, obj=None, error=None):
    if error is not None:
        add(f"invalid/uri-{slug}", "uri", why, uri, error, signature=signature)
        return
    canonical = canon.jcs(obj)
    add(f"uri/{slug}", "uri", why, uri, signature=signature, object=obj, canonical=canonical.decode(),
        sha256=sha(canonical), https="https://mesh.example/cell/" + uri[len("cell://"):])


uri_vector("integer-year", "An integer and a year appear in their lexical forms; - and digits are literal.",
           "cell://stats.example.org/co2?country=DEU&n=-3&year=2024", URI_SIG,
           {"args": {"country": S("DEU"), "n": INT("-3"), "year": YEAR("2024")}, "fn": "co2",
            "ns": "stats.example.org"})
uri_vector("year-leading-zero", "A year below 1000 keeps four digits in a URI.",
           "cell://stats.example.org/co2?country=DEU&n=0&year=0999", URI_SIG,
           {"args": {"country": S("DEU"), "n": INT("0"), "year": YEAR("0999")}, "fn": "co2",
            "ns": "stats.example.org"})
uri_vector("month", "A month appears as YYYY-MM.",
           "cell://stats.example.org/cpi?month=2024-03&series=all", MONTH_SIG,
           {"args": {"month": MONTH("2024-03"), "series": S("all")}, "fn": "cpi", "ns": "stats.example.org"})
uri_vector("year-slice", "A year argument may be open.",
           "cell://stats.example.org/co2?country=DEU&n=1&year=*", URI_SIG,
           {"args": {"country": S("DEU"), "n": INT("1"), "year": "*"}, "fn": "co2", "ns": "stats.example.org"})
for slug, uri, error, why in [
    ("year-two-digits", "cell://stats.example.org/co2?country=DEU&n=1&year=24", "E_CANON_YEAR",
     "A year value is four digits."),
    ("year-fraction", "cell://stats.example.org/co2?country=DEU&n=1&year=2024.0", "E_CANON_YEAR",
     "A year value is not a number."),
    ("integer-fraction", "cell://stats.example.org/co2?country=DEU&n=1.5&year=2024", "E_CANON_INTEGER",
     "An integer value has no fraction."),
    ("integer-leading-zero", "cell://stats.example.org/co2?country=DEU&n=01&year=2024", "E_CANON_INTEGER",
     "An integer value has no leading zero."),
    ("month-thirteen", "cell://stats.example.org/cpi?month=2024-13&series=all", "E_CANON_MONTH",
     "A month value runs from 01 to 12."),
    ("year-percent-digit", "cell://stats.example.org/co2?country=DEU&n=1&year=%32024", "E_CANON_PERCENT",
     "Digits are literal characters: encoding one is E_CANON_PERCENT, as for every value."),
]:
    uri_vector(slug, why, uri, MONTH_SIG if "cpi" in uri else URI_SIG, error=error)

# ---------------------------------------------------------------------------
# Slice objects (4.2, 4.4): range objects of the new types

FN_HASH = canon.function_hash(CO2_DESC)


def slice_vector(slug, why, obj, error=None):
    if error is not None:
        add(f"invalid/slice-{slug}", "slice", why, text(obj), error)
        return
    canonical = canon.jcs(obj)
    add(f"slice/{slug}", "slice", why, text(obj), canonical=canonical.decode(), sha256=sha(canonical),
        slice_id=sha(canonical))


slice_vector("range-year", "A range object over years (4.2).",
             {"args": {"country": S("DEU"), "year": {"hi": "2024", "lo": "2000", "type": "year"}}, "fn": "co2",
              "fn_hash": FN_HASH, "ns": "stats.example.org"})
slice_vector("range-month", "A range object over months.",
             {"args": {"month": {"hi": "2024-12", "lo": "2024-01", "type": "month"}, "series": S("all")},
              "fn": "cpi", "fn_hash": FN_HASH, "ns": "stats.example.org"})
slice_vector("range-integer", "A range object over integers.",
             {"args": {"n": {"hi": "10", "lo": "-10", "type": "integer"}}, "fn": "count", "fn_hash": FN_HASH,
              "ns": "stats.example.org"})
slice_vector("range-year-bad-end", "A range object's ends are values of its type: 24 is not a year.",
             {"args": {"country": S("DEU"), "year": {"hi": "24", "lo": "2000", "type": "year"}}, "fn": "co2",
              "fn_hash": FN_HASH, "ns": "stats.example.org"}, "E_CANON_YEAR")
slice_vector("range-integer-fraction", "Integer range ends have no fraction.",
             {"args": {"n": {"hi": "10.5", "lo": "-10", "type": "integer"}}, "fn": "count", "fn_hash": FN_HASH,
              "ns": "stats.example.org"}, "E_CANON_INTEGER")

# ---------------------------------------------------------------------------
# Calls (5.8): values read by the declared type of their position

CALL_FNS = {
    "stats.example.org/co2": CO2_DESC,
    "stats.example.org/co2_now": stored({"country": SARG, "year": {"type": "year", "valid": True, "default": "asof"}},
                                        NUM("Mt"), ["country", "year"]),
    "stats.example.org/cpi": stored({"month": MVALID, "series": SARG}, NUM("percent"), ["series", "month"]),
    "stats.example.org/rank": stored({"n": IARG, "year": YVALID}, "string", ["n", "year"]),
}
CALL_ENV = {"aliases": {}, "descriptors": [], "functions": CALL_FNS, "now": "2026-03-16T09:00:00.000000Z"}


def call_vector(slug, why, call, uri=None, error=None):
    if error is not None:
        add(f"invalid/call-{slug}", "call", why, call, error, env=CALL_ENV)
    else:
        add(f"call/{slug}", "call", why, call, env=CALL_ENV, uri=uri)


call_vector("year-position", "In a year position an unquoted run of four digits is a year.",
            "stats.example.org/co2(DEU, 2024)", "cell://stats.example.org/co2?country=DEU&year=2024")
call_vector("year-position-leading-zero", "0999 is a year in a year position (the number lexer would refuse it).",
            "stats.example.org/co2(DEU, 0999)", "cell://stats.example.org/co2?country=DEU&year=0999")
call_vector("month-position", "In a month position an unquoted YYYY-MM is a month.",
            "stats.example.org/cpi(all, 2024-03)", "cell://stats.example.org/cpi?month=2024-03&series=all")
call_vector("integer-position", "In an integer position a number token without a fraction is an integer, a "
            "leading - allowed.", "stats.example.org/rank(-3, 2024)", "cell://stats.example.org/rank?n=-3&year=2024")
call_vector("year-labelled", "Labelled arguments are read the same way.",
            "stats.example.org/co2(year: 2024, country: DEU)", "cell://stats.example.org/co2?country=DEU&year=2024")
call_vector("year-default-asof", "A year with the asof default takes the year of the call's asof (7, 16.7).",
            "stats.example.org/co2_now(DEU)?asof=2025-12-31T23:00:00.000000Z",
            "cell://stats.example.org/co2_now?country=DEU&year=2025&asof=2025-12-31T23:00:00.000000Z")
for slug, call, error, why in [
    ("year-two-digits", "stats.example.org/co2(DEU, 24)", "E_CANON_YEAR", "24 is not a year."),
    ("year-fraction", "stats.example.org/co2(DEU, 2024.5)", "E_CANON_YEAR", "A number with a fraction is not a year."),
    ("year-month", "stats.example.org/co2(DEU, 2024-03)", "E_CANON_YEAR", "A month in a year position."),
    ("year-quoted", 'stats.example.org/co2(DEU, "2024")', "E_CANON_TYPE",
     "A quoted string is a string: in a year position it is E_CANON_TYPE."),
    ("year-word", "stats.example.org/co2(DEU, latest)", "E_CANON_TYPE", "A word in a year position."),
    ("month-thirteen", "stats.example.org/cpi(all, 2024-13)", "E_CANON_MONTH", "Month 13 does not exist."),
    ("month-one-digit", "stats.example.org/cpi(all, 2024-3)", "E_CANON_MONTH", "A month has two digits."),
    ("month-year", "stats.example.org/cpi(all, 2024)", "E_CANON_MONTH", "A year in a month position."),
    ("month-date", "stats.example.org/cpi(all, 2024-03-01)", "E_CANON_TYPE",
     "A date token in a month position is a token of another kind."),
    ("integer-fraction", "stats.example.org/rank(1.5, 2024)", "E_CANON_INTEGER", "1.5 is not an integer."),
    ("integer-leading-zero", "stats.example.org/rank(007, 2024)", "E_CANON_INTEGER", "007 is not an integer."),
]:
    call_vector(slug, why, call, error=error)

# ---------------------------------------------------------------------------
# Receipts (8.1, 10.1 step 4): typed values and a year valid-time argument

KEYENV = gv.KEYENV
CO2_CELL = {"args": {"country": S("DEU"), "year": YEAR("2024")}, "fn": "co2", "fn_hash": FN_HASH,
            "ns": "rates.example.org"}


def r(cell, type_, value, summary, valid):
    return gv.signed(gv.receipt(cell, type_, value, summary, "rates-2020", valid=valid), "rates-2020")


def valid_receipt(id_, why, rec):
    payload = canon.receipt_payload(rec)
    add(id_, "receipt", why, text(rec), canonical=payload.decode(), sha256=sha(payload), sig=rec["sig"],
        level="signed", keypair=gv.keypair_fields("rates-2020"), keys=KEYENV)


def invalid_receipt(id_, why, rec, error):
    add(id_, "receipt", why, text(rec), error, keypair=gv.keypair_fields("rates-2020"), keys=KEYENV)


YVALID_ECHO = {"year": YEAR("2024")}
valid_receipt("receipt/year-valid-time", "A stored receipt whose valid-time argument is a year (10.1 step 4).",
              r(CO2_CELL, "number", "650.3", "Germany emitted 650.3 Mt CO2 in 2024.", YVALID_ECHO))
valid_receipt("receipt/integer-value", "A receipt whose value is an integer.",
              r(CO2_CELL | {"fn": "population"}, "integer", "83500000", "The population of Germany in 2024.",
                YVALID_ECHO))
valid_receipt("receipt/year-value", "A receipt whose value is a year.",
              r(CO2_CELL | {"fn": "peak_year"}, "year", "1979", "The year Germany's emissions peaked.", YVALID_ECHO))
valid_receipt("receipt/month-value", "A receipt whose value is a month.",
              r(CO2_CELL | {"fn": "peak_month"}, "month", "2024-01", "The month of the year's peak.", YVALID_ECHO))
invalid_receipt("invalid/receipt-integer-fraction", "An integer value has no fraction (step 3).",
                r(CO2_CELL | {"fn": "population"}, "integer", "83500000.0", "Not canonical.", YVALID_ECHO),
                "E_CANON_INTEGER")
invalid_receipt("invalid/receipt-year-value", "A year value is four digits (step 3).",
                r(CO2_CELL | {"fn": "peak_year"}, "year", "79", "Not canonical.", YVALID_ECHO), "E_CANON_YEAR")
invalid_receipt("invalid/receipt-month-arg", "A month argument is checked in the cell (step 3).",
                r(CO2_CELL | {"args": {"country": S("DEU"), "year": MONTH("2024-13")}}, "number", "1", "Bad month.",
                  {"year": MONTH("2024-13")}), "E_CANON_MONTH")

# ---------------------------------------------------------------------------
# Formulas (15.7, 15.8, 15.10, 15.13): outputs from the reference; values pinned in tests/test_spec_0_7_3.py

STATS = "stats.example.org"
CALC = "calc.example.net"
CO2_FQ = f"{STATS}/co2"
CO2_NOW_FQ = f"{STATS}/co2_now"
POP_FQ = f"{STATS}/population"
CPI_FQ = f"{STATS}/cpi"
CO2_NOW = CALL_FNS[CO2_NOW_FQ]
POP = stored({"country": SARG, "year": YVALID}, "integer", ["country", "year"])
CPI = stored({"month": MVALID, "series": SARG}, NUM("percent"), ["series", "month"])
RV_FQ = f"{STATS}/rank_value"
RV = stored({"n": IARG}, NUM("1"), ["n"])
FUNCTIONS = {CO2_FQ: CO2_DESC, CO2_NOW_FQ: CO2_NOW, POP_FQ: POP, CPI_FQ: CPI, f"{STATS}/rank": CALL_FNS[f"{STATS}/rank"],
             RV_FQ: RV}


def A(t, valid=False, **kw):
    return dict({"type": t, "valid": valid}, **kw)


def NUMA(unit, valid=False):
    return {"type": "number", "unit": unit, "valid": valid}


def sig(args, returns):
    return {"args": args, "order": sorted(args), "returns": returns}


def formula_env(signature, name=f"{CALC}/f"):
    return {"aliases": {}, "functions": dict(FUNCTIONS), "name": name, "signature": signature}


def formula_vector(slug, why, source, signature, error=None):
    vid = f"formula/{slug}" if error is None else f"invalid/formula-{slug}"
    vec = {"id": vid, "kind": "formula", "description": PREFIX + why, "valid": error is None, "input": source,
           "env": formula_env(signature)}
    if error is not None:
        vec["error"] = error
    VECTORS.append(vec)


MT = NUM("Mt")
Y_ = A("year", True)
for slug, src, args, ret, why in [
    ("year-plus-one", "y + 1 a", {"y": Y_}, "year", "A year plus a number in a is a year: a steps a year (15.8)."),
    ("year-minus-year", "y - y0", {"y": Y_, "y0": A("year")}, "integer", "A year minus a year is an integer."),
    ("year-minus-annum", "y - 2000 a", {"y": Y_}, "year", "A step of 2000 years back is written in a: a year "
     "(0024 for 2024)."),
    ("annum-plus-year", "1 a + y", {"y": Y_}, "year", "A number in a plus a year is a year, as 7 d + date is a date."),
    ("year-plus-integer", "y + n", {"y": Y_, "n": A("integer")}, "year", "An integer steps a year."),
    ("year-minus-to-year", "y - to_year(2000)", {"y": Y_}, "integer", "The years between: to_year makes the year."),
    ("year-compare-literal", "y >= 2000", {"y": Y_}, "boolean", "In a comparison a bare literal is a year."),
    ("year-max-literal", "max(y, 2000)", {"y": Y_}, "year", "In max a bare literal is a year."),
    ("year-if-literal", "if y > 2000 then y else 2000", {"y": Y_}, "year", "A branch of if takes a year literal."),
    ("year-of-date", "year_of(d)", {"d": A("date", True)}, "year", "year_of(date) is a year."),
    ("year-of-month", "year_of(m)", {"m": A("month", True)}, "year", "year_of(month) is a year."),
    ("year-start", "year_start(y)", {"y": Y_}, "date", "year_start is the first day of the year."),
    ("month-plus-integer", "m + n", {"m": A("month", True), "n": A("integer")}, "month",
     "A month plus an integer is a month."),
    ("month-plus-mo", "m + 1 mo", {"m": A("month", True)}, "month", "A month plus a number in mo is a month: mo "
     "steps a month (15.8)."),
    ("month-minus-month", "m - m0", {"m": A("month", True), "m0": A("month")}, "integer",
     "A month minus a month is an integer."),
    ("month-of", "month_of(d)", {"d": A("date", True)}, "month", "month_of(date) is a month."),
    ("month-end", "month_end(m)", {"m": A("month", True)}, "date", "month_end is the last day of the month."),
    ("month-literal", "month_of(2024-03-01)", {"d": A("date", True)}, "month",
     "A month has no literal: month_of of a date literal."),
    ("integer-of", "integer(x)", {"x": NUMA("1")}, "integer", "integer(x) makes an integer of a number in 1."),
    ("integer-times-literal", "n * 2", {"n": A("integer")}, "integer", "An integer times a whole literal is an integer."),
    ("integer-divided", "n / 2", {"n": A("integer")}, NUM("1"), "Division gives a number in 1."),
    ("integer-per-capita", "n * x", {"n": A("integer"), "x": NUMA("t")}, NUM("t"),
     "An integer is a number in 1: population times tonnes per person is tonnes."),
    ("integer-plus-half", "n + 0.5", {"n": A("integer")}, NUM("1"), "An integer plus a fraction is a number in 1."),
    ("integer-return-literal", "5", {"n": A("integer")}, "integer", "A whole bare literal is an integer return."),
    ("year-return-literal", "2024", {"n": A("integer")}, "year", "A bare literal from 1000 to 9999 is a year return."),
    ("suffix-mt", "x + 5 Mt", {"x": NUMA("Mt")}, MT, "5 Mt: a new unit suffix (15.2 L6)."),
    ("suffix-mt-no-space", "x + 1Mt", {"x": NUMA("Mt")}, MT, "1Mt: a unit suffix, not a period key (1M)."),
    ("date-plus-week", "d + 1 wk", {"d": A("date", True)}, "date", "A date moves by wk (D140)."),
    ("date-plus-seven-days", "d + 7 d", {"d": A("date", True)}, "date", "A date moves by d, as before."),
    ("instant-plus-week", "i + 2 wk", {"i": A("instant", True)}, "instant", "An instant moves by wk."),
    ("convert-week", 'convert(x, "d")', {"x": NUMA("wk")}, NUM("d"), "convert takes wk in the time group."),
    ("read-year-step", f"{CO2_FQ}(country: c, year: y) - {CO2_FQ}(country: c, year: y - 1 a)",
     {"c": A("string"), "y": Y_}, MT, "A year argument of a read takes a year expression."),
    ("read-year-literal", f"{CO2_FQ}(country: c, year: 2024)", {"c": A("string")}, MT,
     "A read's year argument takes a bare literal year."),
    ("read-year-range", f"sum({CO2_FQ}(country: c, year: [2000..2002]))", {"c": A("string")}, MT,
     "A range over years."),
    ("read-year-default-asof", f"{CO2_NOW_FQ}(country: c)", {"c": A("string")}, MT,
     "An unbound year with the asof default is year_of(date_of(asof())) in the AST (7, 16.7)."),
    ("read-integer-return", f"{POP_FQ}(country: c, year: y) * x", {"c": A("string"), "x": NUMA("t"), "y": Y_},
     NUM("t"), "A read returning an integer is a number in 1."),
    ("at-year-key", f"at({CO2_FQ}(country: c, year: *), 2001)", {"c": A("string")}, MT,
     "at() along a year dimension takes a year literal key."),
    ("last-before-year", f"last_before({CO2_FQ}(country: c, year: *), 2001)", {"c": A("string")}, MT,
     "Years are ordered: last_before works along a year dimension, with a year literal key (15.13)."),
    ("first-after-month", f"first_after({CPI_FQ}(series: s, month: *), month_of(2024-02-01))", {"s": A("string")},
     NUM("percent"), "Months are ordered: first_after works along a month dimension (15.13)."),
]:
    formula_vector(slug, why, src, sig(args, ret))

for slug, src, args, ret, error, why in [
    ("year-times", "y * 2", {"y": Y_}, "year", "E_FORMULA_TYPE", "A year is not a number."),
    ("year-neg", "-y", {"y": Y_}, "year", "E_FORMULA_TYPE", "No negation of a year."),
    ("year-plus-year", "y + y", {"y": Y_}, "year", "E_FORMULA_TYPE", "A year plus a year has no meaning."),
    ("year-plus-bare", "y + 1", {"y": Y_}, "year", "E_FORMULA_AMBIGUOUS", "A bare number next to a year in + is "
     "ambiguous (D138): y + 1 a for the step."),
    ("year-minus-bare-year", "y - 2000", {"y": Y_}, "integer", "E_FORMULA_AMBIGUOUS", "y - 2000 could be a step or "
     "the years since 2000: y - 2000 a, or y - to_year(2000)."),
    ("bare-plus-year", "1 + y", {"y": Y_}, "year", "E_FORMULA_AMBIGUOUS", "A bare number before a year is "
     "ambiguous too."),
    ("year-plus-let-bare", "let k = 1 in y + k", {"y": Y_}, "year", "E_FORMULA_AMBIGUOUS", "A bare number through "
     "a let is still bare: the rule is on the operand's unit, not on the token."),
    ("year-plus-fraction", "y + 1.5", {"y": Y_}, "year", "E_FORMULA_AMBIGUOUS", "Every bare number next to a year "
     "in + or - is E_FORMULA_AMBIGUOUS, a fraction included."),
    ("year-plus-mo", "y + 12 mo", {"y": Y_}, "year", "E_FORMULA_TYPE", "A year steps by a or an integer, not by mo."),
    ("month-plus-bare", "m + 1", {"m": A("month", True)}, "month", "E_FORMULA_AMBIGUOUS", "A bare number next to a "
     "month in + is ambiguous (D139): m + 1 mo for the step."),
    ("month-minus-bare-label", "m - 2024-11", {"m": A("month", True)}, "month", "E_FORMULA_AMBIGUOUS",
     "2024-11 in a body is 2024 - 11: a month written as a label would otherwise step back 2035 months."),
    ("month-plus-annum", "m + 1 a", {"m": A("month", True)}, "month", "E_FORMULA_TYPE",
     "A month steps by mo or an integer, not by a."),
    ("read-year-step-bare", f"{CO2_FQ}(country: c, year: y - 1)", {"c": A("string"), "y": Y_}, MT,
     "E_FORMULA_AMBIGUOUS", "In a read's year argument, y - 1 is still ambiguous: y - 1 a."),
    ("year-plus-number", "y + x", {"y": Y_, "x": NUMA("1")}, "year", "E_FORMULA_TYPE",
     "A number is not an integer: integer(x)."),
    ("year-compare-small", "y > 999", {"y": Y_}, "boolean", "E_FORMULA_TYPE",
     "A bare literal year is from 1000 to 9999: below, to_year(n)."),
    ("month-compare-literal", "m > 2024", {"m": A("month", True)}, "boolean", "E_FORMULA_TYPE",
     "A bare literal is never a month."),
    ("month-of-year", "month_of(y)", {"y": Y_}, "month", "E_FORMULA_TYPE", "month_of takes a date."),
    ("year-start-date", "year_start(d)", {"d": A("date", True)}, "date", "E_FORMULA_TYPE", "year_start takes a year."),
    ("integer-unit-mismatch", "n + x", {"n": A("integer"), "x": NUMA("kg")}, NUM("kg"), "E_FORMULA_UNIT_MISMATCH",
     "An integer is a number in 1: it does not add to kilograms."),
    ("integer-return-number", "x", {"x": NUMA("1")}, "integer", "E_FORMULA_RETURN_TYPE",
     "A number is not an integer return: integer(x)."),
    ("integer-floor", "floor(n)", {"n": A("integer")}, "integer", "E_FORMULA_RETURN_TYPE",
     "floor gives a number, as every operation but + - * abs mod sum min max."),
    ("integer-of-kg", "integer(x)", {"x": NUMA("kg")}, "integer", "E_FORMULA_UNIT_MISMATCH",
     "integer() takes a number in 1."),
    ("date-plus-month", "d + 1 mo", {"d": A("date", True)}, "date", "E_FORMULA_UNIT_MISMATCH",
     "mo never steps a date (D140): add_months(date, n), or the step function of spec-0.8."),
    ("date-plus-annum", "d + 1 a", {"d": A("date", True)}, "date", "E_FORMULA_UNIT_MISMATCH",
     "a never steps a date (D140)."),
    ("instant-plus-annum", "i + 1 a", {"i": A("instant", True)}, "instant", "E_FORMULA_UNIT_MISMATCH",
     "a never moves an instant (D140)."),
    ("date-plus-hours", "d + 7 h", {"d": A("date", True)}, "date", "E_FORMULA_UNIT_MISMATCH",
     "A date moves by d or wk only, as before."),
    ("convert-mo", 'convert(x, "mo")', {"x": NUMA("d")}, NUM("mo"), "E_FORMULA_UNIT_MISMATCH",
     "mo and a never convert."),
    ("convert-mass", 'convert(x, "Mt")', {"x": NUMA("kt")}, MT, "E_FORMULA_UNIT_MISMATCH",
     "The mass group of convert is planned for spec-0.8: nothing converts kt to Mt now."),
    ("mt-plus-kt", "x + 5 kt", {"x": NUMA("Mt")}, MT, "E_FORMULA_UNIT_MISMATCH", "Mt and kt are different units."),
    ("suffix-megatesla", "x + 5 MT", {"x": NUMA("Mt")}, MT, "E_FORMULA_UNIT", "MT is not a listed unit."),
    ("suffix-millitonne", "x + 5 mt", {"x": NUMA("Mt")}, MT, "E_FORMULA_UNIT", "mt is not a listed unit."),
    ("read-year-small-literal", f"{CO2_FQ}(country: c, year: 24)", {"c": A("string")}, MT, "E_FORMULA_TYPE",
     "24 is not a year literal."),
    ("read-integer-number", f"{STATS}/rank(n: x, year: 2024)", {"x": NUMA("1")}, "string", "E_FORMULA_TYPE",
     "An integer argument takes an integer: integer(x)."),
    ("last-before-year-bound", f"last_before({CO2_FQ}(country: c, year: *), 2001, 1 a)", {"c": A("string")}, MT,
     "E_FORMULA_METRIC", "Years have no metric in this revision: no bound along them (15.13)."),
    ("nearest-year", f"nearest({CO2_FQ}(country: c, year: *), 2001)", {"c": A("string")}, MT, "E_FORMULA_METRIC",
     "Years have no metric in this revision."),
    ("interpolate-month", f"interpolate({CPI_FQ}(series: s, month: *), month_of(2024-02-01))", {"s": A("string")},
     NUM("percent"), "E_FORMULA_METRIC", "Months have no metric in this revision: interpolate waits for the period "
     "class."),
    ("within-year", f"within({CO2_FQ}(country: c, year: *), 2001, 1 a)", {"c": A("string")}, MT, "E_FORMULA_METRIC",
     "within needs a metric."),
]:
    formula_vector(slug, why, src, sig(args, ret), error)


# formula-eval: a world with stored cells keyed by year and month

TX = "2025-06-01T00:00:00.000000Z"
EVAL_ASOF = "2026-03-16T00:00:00.000000Z"
KEY_FROM = "2020-01-01T00:00:00.000000Z"


def world_receipts():
    import formula
    rs = []
    for y, v in (("2000", "900.5"), ("2001", "910"), ("2002", "880.25"), ("2026", "600")):
        rs.append(formula.stored_receipt(CO2_DESC, CO2_FQ, {"country": S("DEU"), "year": YEAR(y)}, N(v), TX))
    for y, v in (("2025", "610"), ("2026", "600")):
        rs.append(formula.stored_receipt(CO2_NOW, CO2_NOW_FQ, {"country": S("DEU"), "year": YEAR(y)}, N(v), TX))
    rs.append(formula.stored_receipt(POP, POP_FQ, {"country": S("DEU"), "year": YEAR("2024")}, INT("83500000"), TX))
    for m, v in (("2024-01", "2.9"), ("2024-02", "2.5"), ("2024-03", "2.2")):
        rs.append(formula.stored_receipt(CPI, CPI_FQ, {"month": MONTH(m), "series": S("all")}, N(v), TX))
    for n, v in (("-2", "1.5"), ("3", "2"), ("10", "4")):  # numeric order -2, 3, 10; string order would be -2, 10, 3
        rs.append(formula.stored_receipt(RV, RV_FQ, {"n": INT(n)}, N(v), TX))
    return rs


EVAL_CASES = [
    # slug, body, args (declarations), returns, cell args, why
    ("year-plus-one", "y + 1 a", {"y": Y_}, "year", {"y": YEAR("2024")}, "2024 + 1 a is 2025."),
    ("year-minus-annum", "y - 2000 a", {"y": Y_}, "year", {"y": YEAR("2024")}, "2024 - 2000 a is the year 0024."),
    ("year-plus-integer", "y + n", {"y": Y_, "n": A("integer")}, "year", {"y": YEAR("2024"), "n": INT("-24")},
     "2024 plus the integer -24 is 2000."),
    ("year-plus-annum-value", "y + x", {"y": Y_, "x": NUMA("a")}, "year", {"y": YEAR("2024"), "x": N("3")},
     "A number in a from an argument steps the year: 2027."),
    ("year-half-annum", "y + x", {"y": Y_, "x": NUMA("a")}, "year", {"y": YEAR("2024"), "x": N("0.5")},
     "Half a year is not a whole step: E_FORMULA_DOMAIN, as for a date and half a day."),
    ("year-difference", "y - to_year(2000)", {"y": Y_}, "integer", {"y": YEAR("2024")}, "24 years between."),
    ("year-max", "max(y, 2000)", {"y": Y_}, "year", {"y": YEAR("1999")}, "The later of 1999 and 2000."),
    ("year-range-low", "y - 1 a", {"y": Y_}, "year", {"y": YEAR("0001")}, "Before 0001: E_FORMULA_RANGE."),
    ("year-range-high", "y + 1 a", {"y": Y_}, "year", {"y": YEAR("9999")}, "After 9999: E_FORMULA_RANGE."),
    ("to-year-small", "to_year(n)", {"n": A("integer")}, "year", {"n": INT("999")}, "to_year(999) is 0999."),
    ("to-year-zero", "to_year(n)", {"n": A("integer")}, "year", {"n": INT("0")}, "Year 0 is E_FORMULA_RANGE."),
    ("month-carry", "m + 1 mo", {"m": A("month", True)}, "month", {"m": MONTH("2024-12")},
     "2024-12 plus 1 mo is 2025-01."),
    ("month-back", "m - 13 mo", {"m": A("month", True)}, "month", {"m": MONTH("2024-01")},
     "2024-01 minus 13 mo is 2022-12."),
    ("month-minus-integer", "m - n", {"m": A("month", True), "n": A("integer")}, "month",
     {"m": MONTH("2024-03"), "n": INT("3")}, "2024-03 minus the integer 3 is 2023-12."),
    ("month-difference", "m - m0", {"m": A("month", True), "m0": A("month")}, "integer",
     {"m": MONTH("2024-03"), "m0": MONTH("2023-11")}, "From 2023-11 to 2024-03 is 4 months."),
    ("month-end-leap", "month_end(m)", {"m": A("month", True)}, "date", {"m": MONTH("2024-02")},
     "The last day of February 2024 is the 29th."),
    ("month-range-high", "m + 1 mo", {"m": A("month", True)}, "month", {"m": MONTH("9999-12")},
     "After 9999-12: E_FORMULA_RANGE."),
    ("year-of-month", "year_of(m)", {"m": A("month", True)}, "year", {"m": MONTH("0999-07")}, "The year of 0999-07."),
    ("year-end", "year_end(y)", {"y": Y_}, "date", {"y": YEAR("2024")}, "The last day of 2024."),
    ("integer-of", "integer(x)", {"x": NUMA("1")}, "integer", {"x": N("3")}, "integer(3) is 3."),
    ("integer-of-half", "integer(x)", {"x": NUMA("1")}, "integer", {"x": N("2.5")}, "2.5 is not whole: "
     "E_FORMULA_DOMAIN."),
    ("integer-square-limit", "n * n", {"n": A("integer")}, "integer", {"n": INT("99999999999999999")},
     "A 34-digit product is an integer."),
    ("integer-square-range", "n * n", {"n": A("integer")}, "integer", {"n": INT("100000000000000000")},
     "10^34 is E_FORMULA_RANGE: an integer is never rounded."),
    ("integer-divided", "n / 2", {"n": A("integer")}, NUM("1"), {"n": INT("3")}, "3 / 2 is the number 1.5."),
    ("integer-as-number", "n + 1", {"n": A("integer")}, NUM("1"), {"n": INT("3")},
     "An integer body for a number in 1: the receipt's type is number."),
    ("integer-mod", "mod(n, 3)", {"n": A("integer")}, "integer", {"n": INT("-4")}, "Excel's MOD: -4 mod 3 is 2."),
    ("date-plus-week", "d + 1 wk", {"d": A("date", True)}, "date", {"d": D("2024-02-26")},
     "2024-02-26 plus one week is 2024-03-04, as plus 7 d."),
    ("date-plus-seven-days", "d + 7 d", {"d": A("date", True)}, "date", {"d": D("2024-02-26")},
     "2024-02-26 plus 7 d is 2024-03-04 (today's rule, stated)."),
    ("date-minus-two-weeks", "d - 2 wk", {"d": A("date", True)}, "date", {"d": D("2024-03-04")},
     "Two weeks back."),
    ("date-half-week", "d + 0.5 wk", {"d": A("date", True)}, "date", {"d": D("2024-02-26")},
     "Half a week is 3.5 days: not whole, E_FORMULA_DOMAIN."),
    ("date-half-day", "d + 0.5 d", {"d": A("date", True)}, "date", {"d": D("2024-02-26")},
     "Half a day: E_FORMULA_DOMAIN, as before."),
    ("instant-plus-week", "i + 1 wk", {"i": A("instant", True)}, "instant",
     {"i": {"type": "instant", "value": "2024-02-26T12:00:00.000000Z"}}, "An instant moves by 604800 s."),
    ("convert-weeks", 'convert(x, "d")', {"x": NUMA("wk")}, NUM("d"), {"x": N("2")}, "2 wk is 14 d."),
    ("read-year-step", f"{CO2_FQ}(country: c, year: y) - {CO2_FQ}(country: c, year: y - 1 a)",
     {"c": A("string"), "y": Y_}, MT, {"c": S("DEU"), "y": YEAR("2001")}, "910 - 900.5 is 9.5 Mt."),
    ("read-year-range", f"sum({CO2_FQ}(country: c, year: [2000..2002]))", {"c": A("string")}, MT, {"c": S("DEU")},
     "900.5 + 910 + 880.25 is 2690.75 Mt."),
    ("latest-year", f"latest({CO2_FQ}(country: c, year: *))", {"c": A("string")}, MT, {"c": S("DEU")},
     "The member with the latest year, 2026: 600."),
    ("at-year", f"at({CO2_FQ}(country: c, year: *), 2001)", {"c": A("string")}, MT, {"c": S("DEU")},
     "The member at 2001: 910."),
    ("last-before-year", f"last_before({CO2_FQ}(country: c, year: *), 2025)", {"c": A("string")}, MT, {"c": S("DEU")},
     "The member at or before 2025: 2002, 880.25 (15.13)."),
    ("last-before-year-exact", f"last_before({CO2_FQ}(country: c, year: *), 2001)", {"c": A("string")}, MT,
     {"c": S("DEU")}, "At or before: the member at 2001 itself, 910."),
    ("first-after-year", f"first_after({CO2_FQ}(country: c, year: *), 2003)", {"c": A("string")}, MT, {"c": S("DEU")},
     "The member at or after 2003: 2026, 600."),
    ("last-before-year-none", f"last_before({CO2_FQ}(country: c, year: *), 1999)", {"c": A("string")}, MT,
     {"c": S("DEU")}, "No member at or before 1999: E_FORMULA_ABSENT."),
    ("first-after-month", f"first_after({CPI_FQ}(series: s, month: *), month_of(2023-12-01))", {"s": A("string")},
     NUM("percent"), {"s": S("all")}, "The member at or after 2023-12: 2024-01, 2.9."),
    ("last-before-month", f"last_before({CPI_FQ}(series: s, month: *), m)", {"m": A("month", True), "s": A("string")},
     NUM("percent"), {"m": MONTH("2024-06"), "s": S("all")}, "The member at or before 2024-06: 2024-03, 2.2."),
    ("default-asof-year", f"{CO2_NOW_FQ}(country: c)", {"c": A("string")}, MT, {"c": S("DEU")},
     "The year of the asof's date, 2026: 600."),
    ("read-integer", f"{POP_FQ}(country: c, year: 2024) * x", {"c": A("string"), "x": NUMA("t")}, NUM("t"),
     {"c": S("DEU"), "x": N("0.008")}, "83500000 people times 0.008 t is 668000 t."),
    ("read-month-range", f"max({CPI_FQ}(series: s, month: [month_of(2024-01-01)..month_of(2024-02-01)]))",
     {"s": A("string")}, NUM("percent"), {"s": S("all")}, "The largest of 2024-01 and 2024-02: 2.9."),
    ("integer-key-last", f"last({RV_FQ}(n: *))", {}, NUM("1"), {},
     "Integer keys are ordered numerically: the last member is n = 10 (4), not n = 3 as text would order them."),
    ("integer-key-range", f"sum({RV_FQ}(n: [-2..3]))", {}, NUM("1"), {},
     "A range over integer keys holds -2 and 3, not 10: 1.5 + 2 is 3.5."),
]


def eval_vectors():
    import formula
    receipts = world_receipts()
    for slug, body, args, ret, cell_args, why in EVAL_CASES:
        signature = sig(args, ret)
        env = {"functions": dict(FUNCTIONS)}
        fq = f"{CALC}/f_{slug.replace('-', '_')}"
        descriptor = formula.define(fq, signature, body, env)
        functions = {n: {"descriptor": d, "bound": KEY_FROM} for n, d in FUNCTIONS.items()}
        functions[fq] = {"descriptor": descriptor, "bound": KEY_FROM}
        vec = {"id": f"formula-eval/{slug}", "kind": "formula-eval", "description": PREFIX + why, "valid": True,
               "world": {"functions": functions, "receipts": receipts}, "cell": {"fn": fq, "args": cell_args},
               "asof": EVAL_ASOF}
        out = formula.run_vector(vec)
        if "error" in out:
            vec["id"] = f"invalid/formula-eval-{slug}"
            vec["valid"] = False
            vec["error"] = out["error"]
        else:
            vec.update(out)
        VECTORS.append(vec)


def formula_outputs():
    import formula
    for v in VECTORS:
        if v["kind"] == "formula" and v["valid"]:
            out = formula.run_vector(v)
            if "error" in out:
                raise RuntimeError(f"{v['id']}: {out}")
            v.update(out)


formula_outputs()
eval_vectors()


def main():
    for v in VECTORS:
        path = OUT / f"{v['id']}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(v, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
