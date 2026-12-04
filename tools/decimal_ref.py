# SPDX-License-Identifier: Apache-2.0
"""The second, independent reference for the dialect's decimal arithmetic: written from the spec text, standard library only, sharing no code with tools/fdecimal.py (the first). The dialect's numeric operations and built-ins, written from SPEC 15.7, 15.9 and 15.10 (spec text of the current
datumesh-spec), standard library only. Each operation takes exact Decimals (or dates) and returns the canonical text of
its result (SPEC 3.1: no exponent, no trailing zeros, no negative zero) or a fault code (E_FORMULA_...).

The rule (15.9.1): the exact result, rounded once to 34 significant digits half-even, then the range rule (at most 128
characters in canonical form, else E_FORMULA_RANGE). abs, unary minus, floor and ceiling are exact and not rounded;
round, round_up and round_down are exact then the range rule. The transcendentals follow the named 40-digit
algorithms of 15.9.3 step for step; where an algorithm's result differs from the correctly rounded value, the
algorithm wins (cr_exp etc. give the correctly rounded value, for marking those cases).
The day-count conventions are named by the spec (15.7) but not defined there; they are written here as ISDA 2006 and
Excel define them (30/360_us is Excel's basis 0), and a difference there is one of definition, not arithmetic."""
import datetime as _dt
from decimal import Decimal, Context, ROUND_HALF_EVEN, ROUND_HALF_UP, ROUND_UP, ROUND_DOWN, ROUND_FLOOR, ROUND_CEILING
import decimal as _decimal
from fractions import Fraction

# an exact context: wide enough that nothing an operation forms rounds before the one rounding of the rule
EXACT = Context(prec=1000, rounding=ROUND_HALF_EVEN, Emin=-999999, Emax=999999)
EXACT.traps[_decimal.Inexact] = True
QUANT = Context(prec=1000, rounding=ROUND_HALF_EVEN, Emin=-999999, Emax=999999)   # for quantize, which rounds by design
P34 = Context(prec=34, rounding=ROUND_HALF_EVEN, Emin=-6143, Emax=6144)
P40 = Context(prec=40, rounding=ROUND_HALF_EVEN, Emin=-6143, Emax=6144)
for _c in (P34, P40):
    _c.traps[_decimal.Inexact] = False; _c.traps[_decimal.Rounded] = False
# Plain operators (unary minus, abs, +, scaleb without a context) use the thread's context: it must never round below
# 1000 digits, or a negated 40-digit partial sum would lose digits at Python's default 28.
_decimal.setcontext(Context(prec=1000, rounding=ROUND_HALF_EVEN, Emin=-999999, Emax=999999))


class Fault(Exception):
    """an evaluation fault: the cell has this code and no value"""


def canonical(x):
    if x == 0:
        return "0"
    t = format(x.normalize(EXACT), "f")
    if "." in t:
        t = t.rstrip("0").rstrip(".")
    return t


def range_rule(x):
    if len(canonical(x)) > 128:
        raise Fault("E_FORMULA_RANGE")
    return x


def once(x):
    """round once to 34 digits half-even, then the range rule"""
    return range_rule(P34.plus(x))


def _x(fn, *a):
    """an exact operation in the wide context"""
    return getattr(EXACT, fn)(*a)


# ---------------------------------------------------------------- 15.9.2 operations
def add(a, b): return once(_x("add", a, b))
def sub(a, b): return once(_x("subtract", a, b))
def mul(a, b): return once(_x("multiply", a, b))


def div(a, b):
    if b == 0:
        raise Fault("E_FORMULA_DIV_ZERO")
    # the exact quotient as a fraction, rounded once (correct rounding of a rational)
    return once(P34.divide(a, b))


def neg(a): return range_rule(-a) if a != 0 else Decimal(0)
def abs_(a): return range_rule(abs(a))
def floor(a): return range_rule(a.to_integral_value(rounding=ROUND_FLOOR, context=EXACT))
def ceiling(a): return range_rule(a.to_integral_value(rounding=ROUND_CEILING, context=EXACT))


def _as_int(d):
    if d != d.to_integral_value(context=EXACT):
        raise Fault("E_FORMULA_DOMAIN")
    return int(d)


def pow_int(x, n):
    n = _as_int(n)
    if abs(n) > 1024:
        raise Fault("E_FORMULA_DOMAIN")
    if n == 0:
        return Decimal(1)
    if x == 0:
        if n < 0:
            raise Fault("E_FORMULA_DIV_ZERO")
        return Decimal(0)
    # a magnitude estimate past the range rule fails before computing (15.9.2): log10 |x|^m lies in [adj*m, (adj+1)*m)
    m = abs(n); adj = x.adjusted()
    if adj * m >= 130 or (adj + 1) * m <= -130:
        raise Fault("E_FORMULA_RANGE")
    num, den = x.as_integer_ratio()
    p = Fraction(num, den) ** m
    if n < 0:
        p = 1 / p
    return once(P34.divide(Decimal(p.numerator), Decimal(p.denominator)))


def _round(a, digits, mode):
    d = _as_int(digits)
    if d > 200:
        return range_rule(a)
    if d < -200:
        return Decimal(0)
    return range_rule(a.quantize(Decimal(1).scaleb(-d), rounding=mode, context=QUANT))


def round_(a, digits=Decimal(0)): return _round(a, digits, ROUND_HALF_UP)       # half away from zero
def round_up(a, digits=Decimal(0)): return _round(a, digits, ROUND_UP)
def round_down(a, digits=Decimal(0)): return _round(a, digits, ROUND_DOWN)


def mod(a, b):
    if b == 0:
        raise Fault("E_FORMULA_DIV_ZERO")
    q = Fraction(*a.as_integer_ratio()) / Fraction(*b.as_integer_ratio())
    fl = q.numerator // q.denominator
    return once(_x("subtract", a, _x("multiply", b, Decimal(fl))))


def compare(a, b): return (a > b) - (a < b)


def sum_(xs):
    s = Decimal(0)
    for x in xs:
        s = _x("add", s, x)
    return once(s)


def mean(xs):
    if not xs:
        raise Fault("E_FORMULA_EMPTY")
    s = Decimal(0)
    for x in xs:
        s = _x("add", s, x)
    return once(P34.divide(s, Decimal(len(xs))))


def median(xs):
    if not xs:
        raise Fault("E_FORMULA_EMPTY")
    s = sorted(xs); n = len(s)
    if n % 2:
        return s[n // 2]
    return once(P34.divide(_x("add", s[n // 2 - 1], s[n // 2]), Decimal(2)))


def _stdev(xs, population):
    n = len(xs)
    if n < (1 if population else 2):
        raise Fault("E_FORMULA_EMPTY")
    m = mean(xs)
    ss = Decimal(0)
    for x in xs:
        d = _x("subtract", x, m); ss = _x("add", ss, _x("multiply", d, d))
    ss = once(ss)
    v = once(P34.divide(ss, Decimal(n if population else n - 1)))
    return sqrt(v)


def stdev(xs): return _stdev(xs, False)
def stdev_p(xs): return _stdev(xs, True)
def min_(xs): return min(xs)
def max_(xs): return max(xs)


# ---------------------------------------------------------------- 15.9.3 the named algorithms (40 digits)
PI = Decimal("3.141592653589793238462643383279502884197")
HALF_PI = Decimal("1.570796326794896619231321691639751442099")
LN10 = Decimal("2.302585092994045684017991454684364207601")
HALF_PI_60 = Decimal("1.57079632679489661923132169163975144209858469968755291048747")
LN10_60 = Decimal("2.30258509299404568401799145468436420760110148862877297603333")
RAD_PER_DEG = P40.divide(PI, Decimal(180))


def _isqrt(n):
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


def sqrt40(x):
    """SQRT-T40 before the final rounding: the exact root truncated to 40 significant digits"""
    if x < 0:
        raise Fault("E_FORMULA_DOMAIN")
    if x == 0:
        return Decimal(0)
    num, den = x.as_integer_ratio()           # x = num / den with den a power of 2 times a power of 5
    # scale: sqrt(x) * 10^s = isqrt(x * 10^(2s)) for an s giving at least 41 digits
    s = max(0, 41 - x.adjusted() // 2)
    root = _isqrt(num * 10 ** (2 * s) // den)  # floor of the scaled root (floor of floor is floor: exact truncation)
    # truncate to 40 significant digits
    t = str(root); cut = len(t) - 40
    if cut > 0:
        root //= 10 ** cut
    else:
        cut = 0
    return Decimal(root).scaleb(cut - s)


def sqrt(x): return once(sqrt40(x))


def exp40(x):
    if abs(x) > 300:
        raise Fault("E_FORMULA_RANGE")
    n = P40.divide(x, LN10).to_integral_value(rounding=ROUND_HALF_EVEN)
    r = P40.plus(_x("subtract", x, _x("multiply", n, LN10_60)))
    t = Decimal(1); s = Decimal(1)
    for k in range(1, 48):
        t = P40.divide(P40.multiply(t, r), Decimal(k))
        s = P40.add(s, t)
    return s.scaleb(int(n), context=EXACT)


def exp(x): return once(exp40(x))


def ln40(x):
    if x <= 0:
        raise Fault("E_FORMULA_DOMAIN")
    k = x.adjusted()
    m = x.scaleb(-k, context=EXACT)
    if _x("multiply", m, m) >= 10:
        m = m.scaleb(-1, context=EXACT); k += 1
    z = P40.divide(P40.subtract(m, Decimal(1)), P40.add(m, Decimal(1)))
    z2 = P40.multiply(z, z); p = z; s = Decimal(0)
    for j in range(80):
        s = P40.add(s, P40.divide(p, Decimal(2 * j + 1)))
        p = P40.multiply(p, z2)
    return P40.add(P40.multiply(Decimal(2), s), P40.multiply(Decimal(k), LN10))


def ln(x): return once(ln40(x))


def power(x, y):
    """x ^ y: an integer y is the integer power; otherwise POW-EXPLN"""
    if y == y.to_integral_value(context=EXACT):
        return pow_int(x, y)
    if x == 0:
        if y > 0:
            return Decimal(0)
        raise Fault("E_FORMULA_DIV_ZERO")
    if x < 0:
        raise Fault("E_FORMULA_DOMAIN")
    return once(exp40(P40.multiply(y, ln40(x))))


def sincos40(x):
    if abs(x) > 1000000:
        raise Fault("E_FORMULA_DOMAIN")
    k = int(P40.divide(x, HALF_PI).to_integral_value(rounding=ROUND_HALF_EVEN))
    r = P40.plus(_x("subtract", x, _x("multiply", Decimal(k), HALF_PI_60)))
    r2 = P40.multiply(r, r)
    ts, s, tc, c = r, r, Decimal(1), Decimal(1)
    for j in range(1, 24):
        ts = P40.divide(P40.multiply(P40.multiply(ts, r2), Decimal(-1)), Decimal((2 * j) * (2 * j + 1)))
        s = P40.add(s, ts)
        tc = P40.divide(P40.multiply(P40.multiply(tc, r2), Decimal(-1)), Decimal((2 * j - 1) * (2 * j)))
        c = P40.add(c, tc)
    return [(s, c), (c, -s), (-s, -c), (-c, s)][k % 4]


def sin(x): return once(sincos40(x)[0])
def cos(x): return once(sincos40(x)[1])


def atan2_40(y, x):
    if x == 0 and y == 0:
        raise Fault("E_FORMULA_DOMAIN")
    a, b = abs(y), abs(x)
    t = P40.divide(b, a) if a > b else P40.divide(a, b)
    for _ in range(2):
        t = P40.divide(t, P40.add(Decimal(1), sqrt40(P40.add(Decimal(1), P40.multiply(t, t)))))
    t2 = P40.multiply(t, t); p = t; s = Decimal(0)
    for j in range(32):
        term = P40.divide(p, Decimal(2 * j + 1))
        s = P40.add(s, term) if j % 2 == 0 else P40.subtract(s, term)
        p = P40.multiply(p, t2)
    A = P40.multiply(Decimal(4), s)
    if a > b:
        A = P40.subtract(HALF_PI, A)
    if x < 0:
        A = P40.subtract(PI, A)
    if y < 0:
        A = -A
    return A


def atan2(y, x): return once(atan2_40(y, x))
def pi(): return once(PI)


# ---------------------------------------------------------------- 15.10 haversine and convert
R_EARTH = Decimal("6371008.8")


def haversine(lat1, lon1, lat2, lon2):
    if abs(lat1) > 90 or abs(lat2) > 90 or abs(lon1) > 360 or abs(lon2) > 360:
        raise Fault("E_FORMULA_DOMAIN")
    phi1, phi2 = P40.multiply(lat1, RAD_PER_DEG), P40.multiply(lat2, RAD_PER_DEG)
    dphi = P40.multiply(P40.subtract(lat2, lat1), RAD_PER_DEG)
    dlam = P40.multiply(P40.subtract(lon2, lon1), RAD_PER_DEG)
    s1 = sincos40(P40.divide(dphi, Decimal(2)))[0]; s2 = sincos40(P40.divide(dlam, Decimal(2)))[0]
    h = P40.add(P40.multiply(s1, s1), P40.multiply(P40.multiply(sincos40(phi1)[1], sincos40(phi2)[1]), P40.multiply(s2, s2)))
    h = min(max(h, Decimal(0)), Decimal(1))
    a = atan2_40(sqrt40(h), sqrt40(P40.subtract(Decimal(1), h)))
    d = P40.multiply(P40.multiply(R_EARTH, Decimal(2)), a)
    return range_rule(d.quantize(Decimal("0.001"), rounding=ROUND_HALF_EVEN, context=QUANT))


FACTOR = {"1": "1", "percent": "0.01", "permille": "0.001", "bp": "0.0001", "mm": "0.001", "cm": "0.01", "m": "1", "km": "1000",
          "s": "1", "min": "60", "h": "3600", "d": "86400"}


def convert(x, unit_from, unit_to):
    if (unit_from, unit_to) == ("degC", "K"):
        return once(_x("add", x, Decimal("273.15")))
    if (unit_from, unit_to) == ("K", "degC"):
        return once(_x("subtract", x, Decimal("273.15")))
    return once(P34.divide(_x("multiply", x, Decimal(FACTOR[unit_from])), Decimal(FACTOR[unit_to])))


# ---------------------------------------------------------------- 15.7 dates, day counts, interpolation
def year(d): return Decimal(d.year)
def month(d): return Decimal(d.month)
def day(d): return Decimal(d.day)
def weekday(d): return Decimal(d.isoweekday())


def business_days(a, b):
    """Excel NETWORKDAYS, Saturday and Sunday as the weekend: both ends inclusive, negative when reversed"""
    sign = 1
    if b < a:
        a, b, sign = b, a, -1
    n = 0; d = a
    full, rem = divmod((b - a).days + 1, 7)
    n = full * 5
    for i in range(rem):
        if (a + _dt.timedelta(days=i)).isoweekday() <= 5:
            n += 1
    return Decimal(sign * n)


def _leap(y): return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
def _month_end(d): return (d + _dt.timedelta(days=1)).month != d.month


def year_fraction(a, b, conv):
    if b < a:
        a, b = b, a
    if conv == "act/360":
        return once(P34.divide(Decimal((b - a).days), Decimal(360)))
    if conv == "act/365f":
        return once(P34.divide(Decimal((b - a).days), Decimal(365)))
    if conv == "act/act_isda":
        days = lambda y: 366 if _leap(y) else 365
        if a.year == b.year:
            f = Fraction((b - a).days, days(a.year))
        else:
            f = Fraction((_dt.date(a.year + 1, 1, 1) - a).days, days(a.year)) + Fraction((b - _dt.date(b.year, 1, 1)).days, days(b.year)) + (b.year - a.year - 1)
        return once(P34.divide(Decimal(f.numerator), Decimal(f.denominator)))
    d1, d2 = a.day, b.day
    if conv == "30/360":                 # ISDA 2006 4.16(f), bond basis
        if d1 == 31: d1 = 30
        if d2 == 31 and d1 == 30: d2 = 30
    elif conv == "30e/360":              # ISDA 2006 4.16(g), Eurobond basis
        if d1 == 31: d1 = 30
        if d2 == 31: d2 = 30
    elif conv == "30/360_us":            # Excel basis 0 (NASD)
        if a.month == 2 and _month_end(a):
            if b.month == 2 and _month_end(b): d2 = 30
            d1 = 30
        if d2 == 31 and d1 >= 30: d2 = 30
        if d1 == 31: d1 = 30
    else:
        raise Fault("E_FORMULA_DOMAIN")
    n = 360 * (b.year - a.year) + 30 * (b.month - a.month) + (d2 - d1)
    return once(P34.divide(Decimal(n), Decimal(360)))


def interpolate(pairs, x):
    """linear over (key, value) pairs; a key equal to x gives its value; no extrapolation (E_FORMULA_ABSENT)"""
    kv = sorted(pairs, key=lambda p: p[0])
    for k, v in kv:
        if k == x:
            return v
    lo = [p for p in kv if p[0] < x]; hi = [p for p in kv if p[0] > x]
    if not lo or not hi:
        raise Fault("E_FORMULA_ABSENT")
    (x0, v0), (x1, v1) = lo[-1], hi[0]
    return add(v0, div(mul(sub(v1, v0), sub(x, x0)), sub(x1, x0)))


# ---------------------------------------------------------------- correctly rounded results, for marking hard cases
def cr_exp(x):
    c = Context(prec=34, rounding=ROUND_HALF_EVEN, Emin=-999999, Emax=999999)
    return range_rule(x.exp(c))


def run(f, *a):
    """the canonical text of the result, or its fault code"""
    try:
        return canonical(f(*a))
    except Fault as e:
        return str(e)
    except (_decimal.Overflow, _decimal.InvalidOperation):
        return "E_FORMULA_RANGE"
