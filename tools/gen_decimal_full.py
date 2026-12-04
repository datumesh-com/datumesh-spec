# SPDX-License-Identifier: Apache-2.0
"""Open test vectors for the dialect's arithmetic (X's item 8 suite as vectors), standard library only.
For each of 49 operations and functions, 100,000 seeded random cases (pi: 1), and three compound families of 1,000
expressions: 4,803,001 vectors. Each vector's result is ref.py's (written from SPEC 15.9), a value in canonical text or a
fault code. Classes per operation are listed in CLASSES below and in README.md.
    python3 tools/gen_decimal_full.py OUTDIR [N]         -> OUTDIR/<op>.jsonl.gz, one JSON object per line
A line: {"i": n, "op": ..., "args": [...], "class": ..., "result": ...}; dates are "YYYY-MM-DD"; a list argument
(aggregates) is a JSON list; interpolate's first argument is a list of [key, value] pairs. Compound lines carry
"expr" (the expression in the dialect over a, b, c, ...) and "args" (the values of those names).
exp lines whose algorithm result differs from the correctly rounded one carry "hard": {"correctly_rounded": ...}."""
import datetime as dt, gzip, json, os, random, sys
from decimal import Decimal as D
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import decimal_ref as ref  # noqa: E402

C = ref.canonical


def num(r, digits, e):
    x = D(r.randrange(10 ** (digits - 1), 10 ** digits)).scaleb(e)
    return -x if r.random() < 0.5 else x


def fits(x): return len(C(x)) <= 128


def operand(r, kind):
    """full: 34 digits, moderate exponent; small: few digits; extreme: up to the 128-character limit; any: mixed"""
    if kind == "full":
        return num(r, 34, r.randint(-40, 10))
    if kind == "small":
        return num(r, r.randint(1, 6), r.randint(-4, 2))
    if kind == "extreme":
        while True:
            d = r.randint(1, 34)
            x = num(r, d, r.choice([r.randint(60, 127 - d), r.randint(-126, -60)]))
            if fits(x): return x
    return operand(r, r.choice(["full", "small", "extreme"]))


def must_round(r, op):
    """operands whose exact result has more than 34 digits"""
    while True:
        a, b = num(r, r.randint(20, 34), r.randint(-20, 5)), num(r, r.randint(20, 34), r.randint(-20, 5))
        if op in ("add", "sub"): b = num(r, 34, a.adjusted() - 33 - r.randint(1, 10))
        return a, b


def tie(r, op):
    """an exact result with a 5 at digit 35 and nothing after it (half-even decides)"""
    c = r.randrange(10 ** 33, 10 ** 34) * 10 + 5
    t = D(c).scaleb(r.randint(-30, 0))
    if op == "add":
        b = num(r, r.randint(1, 10), t.adjusted() - r.randint(0, 5)); return t - b, b
    if op == "sub":
        b = num(r, r.randint(1, 10), t.adjusted() - r.randint(0, 5)); return t + b, b
    if op == "mul":
        # t = a * 2^k: a = t / 2 exactly (one more digit possible); a 35-36 digit operand, as stored inputs may be
        return t / 2, D(2)
    if op == "div":
        return t * 4, D(4)


def arith(op, r):
    u = r.random()
    if u < 0.30: return operand(r, "full"), operand(r, "full"), "full"
    if u < 0.50: return must_round(r, op) + ("rounds",)
    if u < 0.70: return tie(r, op) + ("tie",)
    if u < 0.85:
        a, b = operand(r, "extreme"), operand(r, "extreme")
        return a, b, "extreme"
    return operand(r, "small"), operand(r, "small"), "small"


def pos(r):
    x = abs(operand(r, r.choice(["full", "small", "small", "extreme", "any"])))
    return x if x != 0 else D(1)


def dates(r):
    a = dt.date(1950, 1, 1) + dt.timedelta(days=r.randrange(0, 40000))
    if r.random() < 0.15:
        a = dt.date(a.year, r.choice([1, 2, 3, 12]), 1) - dt.timedelta(days=1)
    b = a + dt.timedelta(days=r.randrange(-4000, 4000))
    if r.random() < 0.15:
        b = dt.date(b.year, r.choice([2, 3, 7]), 1) - dt.timedelta(days=1)
    return a, b


YF = {"yf_act360": "act/360", "yf_act365f": "act/365f", "yf_actact": "act/act_isda", "yf_30360": "30/360", "yf_30e360": "30e/360", "yf_30360us": "30/360_us"}
CONV = {"conv_km_to_m": ("km", "m"), "conv_cm_to_km": ("cm", "km"), "conv_h_to_s": ("h", "s"), "conv_s_to_min": ("s", "min"),
        "conv_bp_to_percent": ("bp", "percent"), "conv_degC_to_K": ("degC", "K")}
OPS = ["add", "sub", "mul", "div", "neg", "abs", "floor", "ceiling", "powi", "pow", "cmp", "round", "round_up", "round_down", "mod", "sqrt", "exp", "ln",
       "sin", "cos", "atan2", "pi", "sum", "count", "mean", "median", "stdev", "stdev_p", "min", "max", "haversine"] + list(YF) + \
      ["year", "month", "day", "weekday", "business_days", "interpolate"] + list(CONV)
CLASSES = {
    "add/sub/mul/div": "30% full 34-digit operands, 20% results that must round, 20% exact ties at digit 35, 15% extreme exponents (results may pass the range rule), 15% small; div: 0.2% zero divisors",
    "neg/abs/floor/ceiling": "full, extreme, mixed and small operands",
    "powi": "integer exponents: up to +-40 on 34-digit bases, up to +-1024 on short bases (many past the range rule), +-6 on wide exponents",
    "pow": "a non-integer exponent of up to 12 digits on positive bases (10% any base, giving domain faults)",
    "cmp": "the six comparisons encoded as one number (1 <, 2 <=, 4 >, 8 >=, 16 =, 32 <>): equal operands, operands differing past digit 34, unrelated",
    "round*": "digits from -12 to 40; 20% exact halves at the rounding digit",
    "mod": "full, small and mixed; 0.2% zero divisors",
    "sqrt/ln": "positive operands of every class; sqrt 10% exact squares; 0.3% negative (domain faults)",
    "exp": "10^-30 to 10^3 in magnitude; past 300 a range fault",
    "sin/cos": "60% up to 10^6, 30% near multiples of pi/2, 10% short",
    "atan2": "any; 5% y = 0, 5% x = 0, 1% both (domain fault), 19% |y| = |x|",
    "aggregates": "1 to 12 members of one class; 10% all equal",
    "haversine": "degrees to 10 places; 10% the same point, 5% antipodes",
    "dates": "1950 to 2059, with month ends and February",
    "interpolate": "2 to 8 integer keys from 1 to 39; 90% inside, 10% outside (absent)",
    "convert": "any operand, six unit pairs",
    "compound": "cx_div: four to eight operations with a division in each; cx_cancel: a near cancellation feeding a divisor; cx_mixed: any",
}


def case(op, r):
    """(args, class, result)"""
    R = ref.run
    if op in ("add", "sub", "mul", "div"):
        a, b, cls = arith(op, r)
        if op == "div" and r.random() < 0.002: b = D(0)
        return [a, b], cls, R({"add": ref.add, "sub": ref.sub, "mul": ref.mul, "div": ref.div}[op], a, b)
    if op in ("neg", "abs", "floor", "ceiling"):
        a = operand(r, r.choice(["full", "extreme", "any", "small"]))
        return [a], "any", R({"neg": ref.neg, "abs": ref.abs_, "floor": ref.floor, "ceiling": ref.ceiling}[op], a)
    if op == "powi":
        u = r.random()
        if u < 0.5: x, n = num(r, r.randint(1, 34), r.randint(-10, 2)), r.randint(-40, 40)
        elif u < 0.8: x, n = num(r, r.randint(1, 4), r.randint(-3, 0)), r.randint(-1024, 1024)
        else: x, n = num(r, r.randint(1, 34), r.randint(-20, 20)), r.randint(-6, 6)
        return [x, D(n)], "int", R(ref.power, x, D(n))
    if op == "pow":
        x = pos(r) if r.random() < 0.9 else operand(r, "small")
        y = num(r, r.randint(1, 12), r.randint(-8, -1))
        if y == y.to_integral_value(): y += D("0.5")
        return [x, y], "nonint", R(ref.power, x, y)
    if op == "cmp":
        a = operand(r, r.choice(["full", "small", "extreme"])); u = r.random()
        b = a if u < 0.2 else (a + D(1).scaleb(a.adjusted() - r.randint(33, 60))) if u < 0.5 else operand(r, r.choice(["full", "small"]))
        if not fits(b): b = a
        c = ref.compare(a, b)
        return [a, b], "cmp", str(sum(w for w, ok in ((1, c < 0), (2, c <= 0), (4, c > 0), (8, c >= 0), (16, c == 0), (32, c != 0)) if ok))
    if op in ("round", "round_up", "round_down"):
        a = operand(r, r.choice(["full", "small", "any", "extreme"])); d = r.randint(-12, 40)
        if r.random() < 0.2: a = (D(r.randrange(1, 10 ** 12)) + D("0.5")).scaleb(-d) * r.choice([1, -1])
        return [a, D(d)], "digits", R({"round": ref.round_, "round_up": ref.round_up, "round_down": ref.round_down}[op], a, D(d))
    if op == "mod":
        a, b = operand(r, r.choice(["full", "small", "any"])), operand(r, r.choice(["full", "small", "any"]))
        if r.random() < 0.002: b = D(0)
        return [a, b], "any", R(ref.mod, a, b)
    if op in ("sqrt", "ln"):
        x = pos(r)
        if op == "sqrt" and r.random() < 0.1: x = D(r.randrange(1, 10 ** 17)) ** 2
        if r.random() < 0.003: x = -x
        return [x], "any", R(ref.sqrt if op == "sqrt" else ref.ln, x)
    if op == "exp":
        d = r.randint(1, 34); top = r.randint(-30, 2) if r.random() < 0.9 else r.randint(2, 3)
        x = num(r, d, top - d + 1)
        if abs(x) > 400: x = x.scaleb(-1)
        return [x], "any", R(ref.exp, x)
    if op in ("sin", "cos"):
        u = r.random()
        if u < 0.6: d = r.randint(1, 34); x = num(r, d, r.randint(-20, 6) - d + 1)
        elif u < 0.9: x = ref.P34.multiply(ref.HALF_PI, D(r.randint(-2000, 2000)))
        else: x = num(r, r.randint(1, 10), r.randint(-3, 3))
        if abs(x) > 1000000: x = x.scaleb(-3)
        return [x], "any", R(ref.sin if op == "sin" else ref.cos, x)
    if op == "atan2":
        y, x = operand(r, "any"), operand(r, "any"); u = r.random()
        if u < 0.05: y = D(0)
        elif u < 0.1: x = D(0)
        elif u < 0.11: x = y = D(0)
        elif u < 0.3: x = y * r.choice([1, -1])
        return [y, x], "any", R(ref.atan2, y, x)
    if op == "pi":
        return [], "const", R(ref.pi)
    if op in ("sum", "count", "mean", "median", "stdev", "stdev_p", "min", "max"):
        n = r.randint(1, 12); kind = r.choice(["full", "small", "any"])
        xs = [operand(r, kind) for _ in range(n)]
        if r.random() < 0.1: xs = [xs[0]] * n
        f = {"sum": ref.sum_, "mean": ref.mean, "median": ref.median, "stdev": ref.stdev, "stdev_p": ref.stdev_p, "min": ref.min_, "max": ref.max_, "count": lambda v: D(len(v))}[op]
        return [xs], kind, R(f, xs)
    if op == "haversine":
        v = [num(r, r.randint(1, 12), -r.randint(0, 10)) for _ in range(4)]
        v = [x % 90 if k % 2 == 0 else x % 360 for k, x in enumerate(v)]
        if r.random() < 0.1: v[2], v[3] = v[0], v[1]
        if r.random() < 0.05: v[2], v[3] = -v[0], (v[1] + 180 if v[1] + 180 <= 360 else v[1] - 180)
        return v, "any", R(ref.haversine, *v)
    if op in YF:
        a, b = dates(r); return [a, b], YF[op], R(ref.year_fraction, a, b, YF[op])
    if op in ("year", "month", "day", "weekday"):
        a = dates(r)[0]; return [a], "date", R(getattr(ref, op), a)
    if op == "business_days":
        a, b = dates(r); return [a, b], "date", R(ref.business_days, a, b)
    if op == "interpolate":
        n = r.randint(2, 8); keys = sorted(r.sample(range(1, 40), n)); kind = r.choice(["full", "small"])
        vals = [operand(r, kind) for _ in range(n)]
        x = D(r.randint(keys[0] * 1000, keys[-1] * 1000)).scaleb(-3) if r.random() < 0.9 else D(r.choice([0, 50]))
        return [[[D(k), v] for k, v in zip(keys, vals)], x], kind, R(ref.interpolate, [(D(k), v) for k, v in zip(keys, vals)], x)
    if op in CONV:
        u, v = CONV[op]; x = operand(r, r.choice(["full", "small", "any"]))
        return [x], "%s->%s" % (u, v), R(ref.convert, x, u, v)
    raise KeyError(op)


# ---- compound expressions: each operation rounded as the dialect does; a fault anywhere is the expression's fault
OPF = {"+": ref.add, "-": ref.sub, "*": ref.mul, "/": ref.div}


def tree(r, nops, need_div):
    leaves = ["a"]; t = "a"; names = iter("bcdefghijk")
    for k in range(nops):
        o = "/" if need_div or r.random() < 0.3 else r.choice("+-*")
        nm = next(names)
        t = (o, t, nm) if r.random() < 0.5 else (o, nm, t)
        leaves.append(nm)
    return t, leaves


def ev(t, env):
    if isinstance(t, str): return env[t]
    return OPF[t[0]](ev(t[1], env), ev(t[2], env))


def src(t):
    if isinstance(t, str): return t
    return "(%s %s %s)" % (src(t[1]), t[0], src(t[2]))


def compound(fam, r):
    nops = r.randint(4, 8); t, leaves = tree(r, nops, fam == "cx_div")
    env = {l: operand(r, r.choice(["full", "small"])) for l in leaves}
    if fam == "cx_cancel":   # a divisor that nearly cancels: (p - q) with p, q equal in their first digits
        p = operand(r, "full"); q = p + D(1).scaleb(p.adjusted() - r.randint(20, 40))
        t = ("/", t, ("-", "p", "q")); env.update(p=p, q=q)
    if fam == "cx_mixed":
        env = {l: operand(r, "any") for l in env}
    try:
        res = C(ev(t, env))
    except ref.Fault as e:
        res = str(e)
    return src(t), env, res


def enc(v):
    if isinstance(v, D): return C(v)
    if isinstance(v, dt.date): return v.isoformat()
    if isinstance(v, list): return [enc(x) for x in v]
    return v


if __name__ == "__main__":
    out = sys.argv[1]; N = int(sys.argv[2]) if len(sys.argv) > 2 else 100000
    os.makedirs(out, exist_ok=True)
    for op in (sys.argv[3].split(",") if len(sys.argv) > 3 else OPS + ["cx_div", "cx_cancel", "cx_mixed"]):
        r = random.Random("xv-%s-1" % op)
        n = 1 if op == "pi" else (1000 if op.startswith("cx_") else N)
        with gzip.open(os.path.join(out, op + ".jsonl.gz"), "wt", compresslevel=6) as fh:
            for i in range(1, n + 1):
                if op.startswith("cx_"):
                    e, env, res = compound(op, r)
                    o = {"i": i, "op": op, "expr": e, "args": {k: C(v) for k, v in env.items()}, "class": op, "result": res}
                else:
                    a, cls, res = case(op, r)
                    if op == "atan2" and any(len(t) > 128 for t in enc(a)):
                        # x = -y of a 128-character positive y is 129 characters, not a canonical number (3.1): such a case
                        # is drawn again from a seed of its own, keeping its class (x = -y), so every other case is unchanged
                        r2 = random.Random("xv-atan2-1-redraw-%d" % i)
                        while True:
                            y = operand(r2, "any"); a = [y, -y]
                            if all(len(t) <= 128 for t in enc(a)): break
                        res = ref.run(ref.atan2, y, -y); o_redrawn = True
                    else:
                        o_redrawn = False
                    o = {"i": i, "op": op, "args": enc(a), "class": cls, "result": res}
                    if o_redrawn: o["redrawn"] = "x = -y of a 128-character y was 129 characters; drawn again (README)"
                    if op == "exp" and not res.startswith("E_"):
                        cr = ref.run(ref.cr_exp, a[0])
                        if cr != res: o["hard"] = {"correctly_rounded": cr}
                fh.write(json.dumps(o, separators=(",", ":")) + "\n")
        print(op, n, flush=True)
