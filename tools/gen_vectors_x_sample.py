#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spec-0.7.2: a sample of the full decimal set, in the kind `decimal` (SPEC 11, 15.9, 15.9.4).

The full decimal set is 4,803,045 vectors in 53 gzip files of JSON lines (one vector per line: `i`, `op`, `args`,
`class`, `result`; compound lines carry `expr`), written by tools/gen_decimal_full.py from the spec text and checked
against two references (tools/fdecimal.py with tools/formula.py, and tools/decimal_ref.py). It is too large for git:
it is a release asset, and its checksums are vectors/decimal/SHA256SUMS. This script reads it from a directory given
as an argument and writes about 500 vectors per file as `vectors/decimal/sample-<file>.json`.

The selection is deterministic and the same from the original archive and from the release asset:
- excluded: any line with an operand over 128 characters, and the 11 `atan2` lines 14042, 17476, 38719, 40162,
  55810, 59353, 64725, 75103, 80361, 85604 and 89031 (in the first archive their operand had 129 characters, which no
  evaluator can receive; a later archive draws them again, marked `redrawn`, not yet taken in), every `exp` hard case (a line marked `hard`, the
  whole of `exp_hard_x55.jsonl.gz`, and any `exp` case whose result differs from Python decimal's correctly rounded
  value): the hard-case set is pending (vectors/decimal/README.md);
- kept in full: every `neg` line whose result is `E_FORMULA_RANGE` (a 128-character positive operand, 15.9.2);
- kept per stratum: the first 3 lines (by `i`) of every stratum, a stratum being the line's class, its outcome (the
  fault code, or a value) and the features listed in `features()` below (ties, halves, month ends, the range limit,
  signs, members all equal, exact keys, ...), so every class, every fault code and the extremes appear;
- the rest drawn with random.Random("x-sample-<file>"), up to 500 per file; output in `i` order.

    python3 tools/gen_vectors_x_sample.py ARCHIVE_DIR          # write vectors/decimal/sample-*.json
    python3 tools/gen_vectors_x_sample.py ARCHIVE_DIR --check  # compare with the files in vectors/decimal/

The archive's SHA256SUMS, when present, is checked first.
"""

import datetime as dt
from fractions import Fraction
import gzip
import hashlib
import json
import pathlib
import random
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.append(str(HERE))

OUT = ROOT / "vectors" / "decimal"
PER_FILE = 500
PER_STRATUM = 3
PREFIX = "spec-0.7.2: "

YF = {"yf_act360": "act/360", "yf_act365f": "act/365f", "yf_actact": "act/act_isda", "yf_30360": "30/360",
      "yf_30e360": "30e/360", "yf_30360us": "30/360_us"}
CONV = {"conv_km_to_m": ("km", "m"), "conv_cm_to_km": ("cm", "km"), "conv_h_to_s": ("h", "s"),
        "conv_s_to_min": ("s", "min"), "conv_bp_to_percent": ("bp", "percent"), "conv_degC_to_K": ("degC", "K")}
AGGREGATES = ("sum", "count", "mean", "median", "stdev", "stdev_p", "min", "max")
MPDECIMAL_OPS = ("sqrt", "exp", "ln", "pow")
HARD_FILE = "exp_hard_x55"


def op_of(name):
    """The op of the kind decimal for a file of the full set."""
    if name == "powi":
        return "power"
    if name == HARD_FILE:  # the exp cases whose algorithm result differs from the correctly rounded one
        return "exp"
    if name in YF:
        return "year_fraction"
    if name in CONV:
        return "convert"
    if name.startswith("cx_"):
        return "expr"
    return name


def case_of(name, line):
    """The case (argument array) of the kind decimal for a line of the full set."""
    a = line["args"]
    if name.startswith("cx_"):
        return [line["expr"], dict(sorted(a.items()))]
    if name in AGGREGATES:
        return list(a[0])
    if name in YF:
        return [a[0], a[1], YF[name]]
    if name in CONV:
        return [a[0], *CONV[name]]
    return list(a)


def strings(x):
    if isinstance(x, list):
        for y in x:
            yield from strings(y)
    elif isinstance(x, dict):
        for y in x.values():
            yield from strings(y)
    else:
        yield x


ATAN2_LEFT_OUT = frozenset({14042, 17476, 38719, 40162, 55810, 59353, 64725, 75103, 80361, 85604, 89031})


def receivable(line):
    """Every operand is at most 128 characters (an input over the canonical form's limit is rejected first), and the
    line is not one of the 11 atan2 lines left out for now: in the first archive their x = -y had 129 characters; the
    experiments session has since drawn them again (marked `redrawn`), and they stay out until that is taken in."""
    if line["op"] == "atan2" and (line["i"] in ATAN2_LEFT_OUT or "redrawn" in line):
        return False
    return all(len(s) <= 128 for s in strings(line["args"]))


def _date(s):
    return dt.date(int(s[:4]), int(s[5:7]), int(s[8:]))


def _month_end(d):
    return (d + dt.timedelta(days=1)).month != d.month


def _sign(s):
    return "-" if s.startswith("-") else ("0" if s == "0" else "+")


def _frac(s):
    neg = s.startswith("-")
    w, _, f = s.lstrip("-").partition(".")
    v = Fraction(int(w + f), 10 ** len(f))
    return -v if neg else v


def features(name, line):
    """The stratum features of a line beyond its class and outcome."""
    a, r = line["args"], line["result"]
    long_ = any(len(s) >= 120 for s in strings(a)) or len(r) >= 120
    if name in ("add", "sub", "mul", "div", "mod"):
        return (long_, _sign(a[0]), _sign(a[1]))
    if name in ("neg", "abs", "floor", "ceiling"):
        return (long_, len(a[0]) == 128, _sign(a[0]), "." in a[0])
    if name == "powi":
        n = int(a[1])
        return (_sign(a[0]), _sign(a[1]), abs(n) > 40, n == 0)
    if name == "pow":
        return (_sign(a[0]), _sign(a[1]))
    if name == "cmp":
        return (r,)
    if name in ("round", "round_up", "round_down"):
        d = int(a[1])
        x = abs(_frac(a[0]) * Fraction(10) ** d)
        half = x - (x.numerator // x.denominator) == Fraction(1, 2)
        return (half, _sign(a[0]), (d > 0) - (d < 0), long_)
    if name in ("sqrt", "exp", "ln", "sin", "cos"):
        return (long_, _sign(a[0]))
    if name == "atan2":
        return (a[0] == "0", a[1] == "0", a[0].lstrip("-") == a[1].lstrip("-"), _sign(a[0]), _sign(a[1]), long_)
    if name in AGGREGATES:
        xs = a[0]
        return (len(xs) == 1, len(set(xs)) == 1 and len(xs) > 1, long_)
    if name == "haversine":
        return (a[0] == a[2] and a[1] == a[3], a[2] == ("-" + a[0] if not a[0].startswith("-") else a[0][1:]))
    if name in YF:
        d1, d2 = sorted((_date(a[0]), _date(a[1])))
        return (d1.day == 31, d2.day == 31, d1.day == 30, d1.month == 2 and _month_end(d1),
                d2.month == 2 and _month_end(d2), a[0] > a[1], a[0] == a[1])
    if name in ("year", "month", "day", "weekday"):
        d = _date(a[0])
        return (_month_end(d), d.month == 2 and d.day == 29)
    if name == "business_days":
        d1, d2 = _date(a[0]), _date(a[1])
        return (a[0] > a[1], a[0] == a[1], d1.isoweekday() > 5, d2.isoweekday() > 5)
    if name == "interpolate":
        return (any(k == a[1] for k, _ in a[0]), len(a[0]) == 2)
    if name in CONV:
        return (long_, _sign(a[0]))
    return ()


def read_archive(archive):
    """{file name without .jsonl.gz: [line, ...]}; the archive's SHA256SUMS checked when present."""
    archive = pathlib.Path(archive)
    sums = archive / "SHA256SUMS"
    if sums.exists():
        for row in sums.read_text().splitlines():
            h, f = row.split()
            if hashlib.sha256((archive / f).read_bytes()).hexdigest() != h:
                raise SystemExit(f"checksum differs: {f}")
    out = {}
    for path in sorted(archive.glob("*.jsonl.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            out[path.name[:-len(".jsonl.gz")]] = [json.loads(row) for row in fh]
    return out


def mpdecimal(op, case):
    import decimal
    import gen_formula  # the correctly rounded reference of the kind decimal (SPEC 11)
    try:
        return gen_formula.mpdecimal_reference(op, case)
    except (decimal.Overflow, decimal.Underflow):  # far outside the range rule: the result is a fault
        return None


def select(name, lines, hard_args=frozenset()):
    """The chosen lines of one file, in `i` order."""
    pool = [ln for ln in lines if receivable(ln)]
    if name == "exp":
        pool = [ln for ln in pool if "hard" not in ln and ln["args"][0] not in hard_args
                and (ln["result"].startswith("E_") or mpdecimal("exp", ln["args"]) == ln["result"])]
    keep = {ln["i"] for ln in pool if name == "neg" and ln["result"] == "E_FORMULA_RANGE"}
    seen = {}
    for ln in pool:
        outcome = ln["result"] if ln["result"].startswith("E_") else "value"
        key = (ln["class"], outcome) + features(name, ln)
        if seen.get(key, 0) < PER_STRATUM:
            seen[key] = seen.get(key, 0) + 1
            keep.add(ln["i"])
    rest = [ln["i"] for ln in pool if ln["i"] not in keep]
    want = max(0, min(PER_FILE, len(pool)) - len(keep))
    keep |= set(random.Random("x-sample-" + name).sample(rest, min(want, len(rest))))
    return [ln for ln in pool if ln["i"] in keep]


def vector(name, chosen):
    op = op_of(name)
    cases = [case_of(name, ln) for ln in chosen]
    vec = {"id": "decimal/sample-" + name.replace("_", "-").lower(), "kind": "decimal",
           "description": PREFIX + f"a sample of the full decimal set (vectors/decimal/SHA256SUMS), {len(cases)} lines of "
           f"{name}.jsonl.gz chosen by tools/gen_vectors_x_sample.py: every class, outcome and stratum, the range "
           "limit, ties and halves; each case's result to the last digit (SPEC 15.9, 15.9.4).",
           "valid": True, "op": op, "source": name + ".jsonl.gz", "lines": [ln["i"] for ln in chosen], "cases": cases}
    results = [ln["result"] for ln in chosen]
    if op in MPDECIMAL_OPS:
        ref = [None if r.startswith("E_") else mpdecimal(op, c) for c, r in zip(cases, results)]  # null on a fault
        vec["mpdecimal"] = ref
        vec["hard_cases"] = sum(1 for a, b in zip(results, ref) if b is not None and not a.startswith("E_") and a != b)
    vec["results"] = results
    return vec


def build(archive):
    files = read_archive(archive)
    hard_args = frozenset(ln["args"][0] for ln in files.pop(HARD_FILE, []))
    return [vector(name, select(name, lines, hard_args)) for name, lines in sorted(files.items())]


def text(vec):
    return json.dumps(vec, indent=2, ensure_ascii=False) + "\n"


def main(argv):
    if len(argv) not in (2, 3) or (len(argv) == 3 and argv[2] != "--check"):
        print(__doc__)
        return 2
    vectors = build(argv[1])
    if len(argv) == 3:
        bad = [v["id"] for v in vectors if (ROOT / "vectors" / (v["id"] + ".json")).read_text(encoding="utf-8") != text(v)]
        print(f"{len(vectors) - len(bad)}/{len(vectors)} sample files equal" + ("" if not bad else ": " + ", ".join(bad)))
        return 1 if bad else 0
    for vec in vectors:
        (ROOT / "vectors" / (vec["id"] + ".json")).write_text(text(vec), encoding="utf-8")
    total = sum(len(v["cases"]) for v in vectors)
    for vec in vectors:
        print(f"{vec['id']:40s} {vec['op']:14s} {len(vec['cases'])}")
    print(f"{len(vectors)} files, {total} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
