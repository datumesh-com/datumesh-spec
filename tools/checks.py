#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference for the checks beside a figure (SPEC.md 16.10, provisional): the way of a figure as of A, the checks on it,
and what they say together. Slow and plain; a test tool, not a library.

    checks_of(world, fn, args, asof, fuel=None, withheld=(), elsewhere=None, look_at=None)

`world` is a Walk: a formula.World that notes which cells each evaluation reads. It takes the
overrides of a what-if (5.9): a value for a cell, and members of a stored slice added, removed or all given.
"""

import canon
import formula as F

NEVER = "9999-12-31T23:59:59.999999Z"


class Walk(F.World):
    def __init__(self, spec, overrides=()):
        super().__init__(spec["functions"], spec.get("receipts", []), max_depth=spec.get("max_depth", 2000),
                         blobs={h: bytes.fromhex(x) for h, x in spec.get("blobs", {}).items()}, classes=spec.get("classes"))
        self.cells = {}  # (cell id, instant) -> (function name, arguments, function hash)
        self.read = {}  # (cell id, instant) -> the cells its evaluation read, in order, each with whether by a pin (super)
        self.pinned = False  # the next read is a pinned one
        self.reader = [None]  # the cells being evaluated
        given, self.gone, slices = canon.whatif_cells(overrides)
        self.removed = set(self.gone)
        self.given = {cid: F.Answer(self.made(*g, F.MIN_INSTANT)) for cid, g in given.items()}  # cell id -> its answer
        for cells in self.by_hash.values():
            for cid, versions in cells.items():
                if cid not in given and any(canon.is_slice_member(s, versions[0][0]) for s in slices):
                    self.gone.add(cid)
        for cid, (cell, value) in given.items():
            for e in self.by_hash.get(cell["fn_hash"], {}).get(cid, []):  # versions() gives the versions there are, with the value
                if "withdrawn" not in e[0]:
                    e[:] = [self.made(cell, value, e[0]["tx"], e[0]["asof"]), None]
            # A cell that was never recorded is among those a list looks at. It has no version, and versions() must find none:
            # its time is after every other.
            self.by_hash.setdefault(cell["fn_hash"], {}).setdefault(cid, [[self.made(cell, value, NEVER), None]])

    def check_removed(self, asof):
        """5.9: a removed cell is recorded, as of the scenario's instant."""
        recorded = {cid: h for h, cells in self.by_hash.items() for cid in cells}
        for cid in self.removed:
            a = super().stored_answer(recorded.get(cid), cid, asof)
            if a is None or a.withdrawn:
                canon.fail("E_SLICE_MEMBER", "a cell that is not recorded is removed")

    def made(self, cell, value, tx, asof=None):
        return F.stored_receipt(self.descriptor_by_hash(cell["fn_hash"]), f"{cell['ns']}/{cell['fn']}", cell["args"], value, tx, asof)

    def stored_answer(self, fn_hash, cid, asof):
        """What a recorded cell holds in the scenario, at every instant (5.9): each list, and each read alone, asks here."""
        if cid in self.gone:
            return None
        return self.given.get(cid) or super().stored_answer(fn_hash, cid, asof)

    def passed(self, cell, asof):
        key = (canon.cell_id(cell), asof)
        self.cells[key] = (f"{cell['ns']}/{cell['fn']}", cell["args"], cell["fn_hash"])
        self.read.setdefault(self.reader[-1], []).append((key, self.pinned))
        self.pinned = False
        return key

    def answer_pinned(self, fq, fn_hash, args, asof):
        self.pinned = True
        return super().answer_pinned(fq, fn_hash, args, asof)

    def answer(self, fq, args, asof):
        ns, _, fn = fq.rpartition("/")
        key = self.passed({"args": args, "fn": fn, "fn_hash": self.binding(fq, asof)[1], "ns": ns}, asof)
        if key[0] in self.given:
            return self.given[key[0]]
        self.reader.append(key)
        try:
            return super().answer(fq, args, asof)
        finally:
            self.reader.pop()


def call_of(fq, args, at, asof):
    """The canonical call of a cell, with its instant when that is not the figure's."""
    return canon._canonical_call(fq, None, args, at if at != asof else None)


def class_of(world, key):
    """The class a cell's function is a method of, as bound at the cell's instant (16.10), with its name and the method's;
    None when there is none, or when it holds another function for the method."""
    fq, _, fn_hash = world.cells[key]
    cname, _, m = fq.rpartition("/")
    desc = world.classes_at(key[1]).get(cname)
    return None if desc is None or desc["methods"].get(m) != fn_hash else (cname, m, desc)


def corrects(world, reader, key, pinned):
    """16.10: `reader` is an override that reads by super the very figure it corrects, and answers for it."""
    (a, args_a, _), (b, args_b, _) = world.cells[reader], world.cells[key]
    return pinned and a.rpartition("/")[2] == b.rpartition("/")[2] and args_a == args_b and class_of(world, reader) is not None


def on_the_way(world, root, asof, elsewhere, look_at=None):
    """The cells whose checks count: the figure's own and every one that its evaluation reads, but for those that are only
    read by the override that corrects them. Returns them, what other meshes say, and whether all could be looked at
    (`look_at`: at most so many cells)."""
    here, there, unknown, seen, todo, counted = [], [], set(), {root}, [root], {root}
    while todo:
        if look_at is not None and look_at <= 0:
            return [k for k in here if k in counted], there, False
        look_at = None if look_at is None else look_at - 1
        key = todo.pop()
        fq, args, fn_hash = world.cells[key]
        call = call_of(fq, args, key[1], asof)
        if call in elsewhere:
            if elsewhere[call] is not None:
                there.append(elsewhere[call])
            elif (fq, fn_hash) not in unknown:  # one for each function, not for each of its cells
                unknown.add((fq, fn_hash))
                there.append(None)
            continue
        here.append(key)
        for k, pinned in world.read.get(key, []):
            if not corrects(world, key, k, pinned):
                counted.add(k)
            if k not in seen:
                seen.add(k)
                todo.append(k)
    return [k for k in here if k in counted], there, True


def check_cells(world, keys, asof):
    """The check cells of these cells: from the canonical call to (function name, function hash, arguments, instant), or to
    None for an inherited check whose class has no name bound to its hash (16.3): it cannot be read."""
    out = {}
    held = [b["descriptor"] for bindings in world.classes.values() for b in bindings]  # known by hash, bound or not
    for key in keys:
        found, args, at = class_of(world, key), world.cells[key][1], key[1]
        if found is None:
            continue
        cname, m, desc = found
        for c in desc.get("checked_by", {}).get(m, []):
            h = desc["methods"][c]
            sig = world.descriptor_by_hash(h)["signature"]["args"]
            cargs = {n: args[n] for n in sig}
            try:
                cfq = canon._method_fq(world.classes_at(at), cname, desc, c, held)
            except canon.DatumeshError:
                out[call_of(f"{cname}/{c}", cargs, at, asof)] = None
                continue
            out[call_of(cfq, cargs, at, asof)] = (cfq, h, cargs, at)
    return out


def word_of(world, check, fuel):
    """What one check says: its request, with its own fuel. Anything but the three words is not_checked."""
    fq, h, args, at = check
    try:
        if world.binding(fq, at)[1] != h:
            return "not_checked"
        kind, text = world.get(fq, args, at, fuel=fuel).value
    except F.FormulaError:
        return "not_checked"
    return text if kind == "string" and text in ("agreed", "explained", "not_agreed") else "not_checked"


def together(words, there=(), unfinished=False):
    """The member `checks`. words: from the call of each check cell to its word; there: what other meshes say of a cell of
    theirs, a member `checks`, and None once for each function of which that is not known."""
    counts = {w: sum(x == w for x in words.values()) for w in canon.CHECK_WORDS}
    first = {call for call, w in words.items() if w == "not_agreed"}
    for c in there:
        if c is None:
            counts["not_checked"] += 1
            continue
        for w in counts:
            counts[w] += c[w]
        first |= set(c.get("first_not_agreed", []))
        unfinished = unfinished or "unfinished" in c
    out = dict(counts, status=canon.checks_status(counts, unfinished))
    if first:
        out["first_not_agreed"] = sorted(first, key=canon._utf16_key)[:canon.FIRST_NOT_AGREED]
    if unfinished:
        out["unfinished"] = True
    return out


def checks_of(world, fn, args, asof, fuel=None, withheld=(), elsewhere=None, look_at=None):
    """(the figure's answer, its checks). A figure without a value has none: its fault is raised."""
    world.check_removed(asof)
    world.read[None] = []
    figure = world.get(fn, args, asof, fuel=fuel)
    root = world.read[None][0][0]
    here, there, whole = on_the_way(world, root, asof, elsewhere or {}, look_at)
    cells = check_cells(world, here, asof)
    words = {call: "not_checked" if call in withheld or cells[call] is None else word_of(world, cells[call], fuel) for call in sorted(cells)}
    return figure, together(words, there, not whole)


def run_vector(vec):
    try:
        world = Walk(vec["world"], vec.get("overrides", ()))
        figure, said = checks_of(world, vec["cell"]["fn"], vec["cell"]["args"], vec["asof"], vec.get("fuel"),
                                 vec.get("withheld", ()), vec.get("elsewhere"))
    except F.FormulaError as e:
        return dict({"error": e.code, "detail": str(e)}, **({} if e.stop is None else {"stop": e.stop}))
    return {"value": F.typed(figure.value), "checks": said}
