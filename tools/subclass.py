#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference for late binding and `super` when a subclass is defined (SPEC.md 16.3 "An override reaches the
parent's formulas", provisional, the class layer). It works on the canonical AST, where every read of an object's
method is one form. Slow and plain; a test tool, not a library.

    define_subclass(name, source, env)

`source` is the class as its author writes it (16.1), a method being a function hash or {"formula", "signature"}.
`env` holds {"functions": {name: descriptor}, "classes": {name: flattened descriptor}}, and optionally "descriptors"
(functions known by hash only), "class_descriptors" (classes known by hash only) and "aliases".
"""

import canon
import formula as F

PREFIX = "super_"


def split(m):
    """super_super_a -> (2, "a"); a -> (0, "a")."""
    n = 0
    while m.startswith(PREFIX):
        n, m = n + 1, m[len(PREFIX):]
    return n, m


def seen_as(n, m):
    """The name by which a class reads the method m of its nth ancestor (0 is its parent)."""
    return PREFIX * (n + 1) + m


def fail(code, detail, m):
    canon.fail(code, detail, f"$.methods.{m}")


def reads(node):
    """Every read node of an AST."""
    if isinstance(node, dict):
        if node.get("node") == "read":
            yield node
        for v in node.values():
            yield from reads(v)
    elif isinstance(node, list):
        for v in node:
            yield from reads(v)


def own_object(read, keys):
    """The read's key arguments are the method's own, unchanged (a name is never shadowed, 15.4)."""
    return all(read["args"].get(k) == {"node": "var", "name": k} for k in keys)


class Define:
    def __init__(self, name, source, env):
        self.name, self.source, self.env = name, source, env
        self.classes = env.get("classes", {})
        self.held = list(self.classes.values()) + list(env.get("class_descriptors", []))
        fns = list(env.get("functions", {}).values()) + list(env.get("descriptors", []))
        self.by_hash = {canon.function_hash(d): d for d in fns}
        # The ancestors, the parent first: (the name bound to the hash, or None; the flattened descriptor).
        self.up, h = [], source.get("parent")
        while h is not None:
            desc = next((d for d in self.held if canon.class_hash(d) == h), None)
            if desc is None:
                if not self.up:
                    canon.fail("E_CLASS_PARENT", "no class descriptor for the parent's hash", "$.parent")
                break
            bound = [n for n in canon.keys_in_order(self.classes) if canon.class_hash(self.classes[n]) == h]
            self.up.append((bound[0] if bound else None, desc))
            h = desc.get("parent")

    # What an ancestor holds.
    def method(self, n, m):
        return self.up[n][1]["methods"].get(m) if n < len(self.up) else None

    def top(self, n, m, same):
        """The last of the run of ancestors from the nth that have m (by the same hash when `same`)."""
        while self.method(n + 1, m) is not None and (not same or self.method(n + 1, m) == self.method(n, m)):
            n += 1
        return n

    def read_as(self, n, m):
        name = self.up[self.top(n, m, True)][0]
        return None if name is None else f"{name}/{m}"

    def keys(self, n, m):
        return self.up[self.top(n, m, False)][1]["order"]

    def is_lookup(self, n, m):
        return any(self.up[i][1].get("lookup") == m for i in range(n, self.top(n, m, False) + 1))

    def body(self, n, m):
        """(signature, AST, [(read, target)]) of the nth ancestor's m as the parent sees it, or None when it is no
        formula. A target is ("this", method), itself too, or ("super", ancestor, method)."""
        made = [(i, seen_as(n - i - 1, m)) for i in range(n) if self.method(i, seen_as(n - i - 1, m))]
        at, called = made[0] if made else (self.top(n, m, True), m)
        d = self.by_hash.get(self.method(at, called))
        if d is None:
            fail("E_CLASS_METHOD", f"the function of the inherited method {m} is not known", m)
        if d["code"]["lang"] != "formula":
            return None
        fq = f"{self.up[at][0]}/{called}"
        ast = self.stored_ast(d, fq)
        mine = [] if self.is_lookup(n, m) else self.keys(n, m)
        out = []
        for r in reads(ast):
            t = self.target(r, at)
            keys = t and self.keys(at if t[0] == "this" else t[1], t[-1])
            if t is not None and set(keys) <= set(mine) and own_object(r, keys):
                out.append((r, t))
        return d["signature"], ast, out

    def stored_ast(self, d, fq, own=None):
        functions = dict(self.env.get("functions", {}), **(own or {}))
        env = dict(self.env, functions=functions, name=fq, signature=d["signature"], stored_body=True, allow_pins=True, by_hash=self.by_hash.get)
        return F.canonical_ast(d["code"]["body"], env)

    def target(self, r, at):
        """What a read in a formula of the ancestor `at` is of, by its name or its pin."""
        cls, _, m = r["fn"].rpartition("/")
        if "fn_hash" in r:
            return self.pinned(r, at + 1)
        k, base = split(m)
        if k:
            known = cls == self.up[at][0] and self.method(at, m) and self.method(at + k, base)
            return ("super", at + k, base) if known else None
        if self.method(at, m) is None or self.is_lookup(at, m):
            return None
        if self.read_as(at, m) is None:
            return ("this", m)  # refused below, if it is replaced
        return ("this", m) if self.read_as(at, m) == r["fn"] else None

    def pinned(self, r, start):
        m = r["fn"].rpartition("/")[2]
        for n in range(start, len(self.up)):
            if self.method(n, m) == r["fn_hash"]:
                return ("super", n, m)
        return None

    # What the overrides reach.
    def replaced(self, t):
        if t[0] == "this":
            return t[1] in self.own or (0, t[1]) in self.reached
        return t[0] == "super" and t[1:] in self.reached

    def follow(self, own):
        self.own, self.reached = own, set()
        while True:
            more = {at for at, b in self.bodies.items()
                    if at not in self.reached and any(self.replaced(t) for _, t in b[2])}
            if not more:
                return
            self.reached |= more

    def load(self):
        self.bodies, todo = {}, [(0, m) for m in self.up[0][1]["methods"] if not split(m)[0]]
        seen = set()
        while todo:
            at = todo.pop()
            if at in seen:
                continue
            seen.add(at)
            b = self.body(*at)
            if b is not None:
                self.bodies[at] = b
                todo += [t[1:] for _, t in b[2] if t[0] == "super"]

    def rebuilt(self):
        return sorted(m for n, m in self.reached if n == 0 and m not in self.own)

    def as_seen(self, ast, targets):
        """The AST as this class sees it: the reads replaced are of this class's methods."""
        old = [(dict(r), r) for r, _ in targets]
        for r, t in targets:
            if self.replaced(t):
                if t[0] == "this" and self.read_as(0, t[1]) is None:
                    canon.fail("E_CLASS_PARENT", f"no class name is bound to the class that defines {t[1]}", "$.parent")
                r["fn"] = f"{self.name}/" + (t[1] if t[0] == "this" else seen_as(*t[1:]))
                r.pop("fn_hash", None)
        text = F.print_ast(ast)
        for was, r in old:  # the AST is the ancestor's: left as it was
            r.clear()
            r.update(was)
        return text

    def flat(self, methods):
        """This class as `this` sees it while its methods are compiled."""
        up = self.up[0][1] if self.up else {"keys": {}, "order": [], "methods": {}}
        kept = {m: h for m, h in up["methods"].items() if not split(m)[0]}
        return dict({k: v for k, v in self.source.items()}, keys=dict(up["keys"], **self.source["keys"]),
                    order=up["order"] + self.source["order"], methods=dict(kept, **methods))

    def known(self, signatures):
        """The class's own functions while it is defined: the formulas by their signatures, the others by their hashes."""
        stubs = {n: {"code": {"body": "", "lang": "formula"}, "inputs": [], "signature": s} for n, s in signatures.items()}
        hashes = {n: h for n, h in self.given.items() if n not in stubs}
        functions = {f"{self.name}/{n}": self.by_hash[h] for n, h in hashes.items() if h in self.by_hash}
        functions.update({f"{self.name}/{n}": d for n, d in stubs.items()})
        return stubs, hashes, functions

    def compile(self, m, body, sig, signatures, stored):
        """The descriptor of the method m."""
        stubs, hashes, own = self.known(signatures)
        cls = self.flat(dict(hashes, **{n: canon.function_hash(d) for n, d in stubs.items()}))
        functions = dict(self.env.get("functions", {}), **own)
        functions.pop(f"{self.name}/{m}", None)
        env = dict(self.env, name=f"{self.name}/{m}", signature=sig, functions=functions, method_of=self.name,
                   classes=dict(self.classes, **{self.name: cls}), by_hash=self.by_hash.get)
        if stored:
            env.update(stored_body=True, allow_pins=True)
        c = F.compile(body, env)
        return {"code": {"body": c.body, "lang": "formula"}, "inputs": c.inputs, "signature": sig}

    def run(self):
        written = self.source["methods"]
        for m in written:
            if split(m)[0]:
                fail("E_CLASS_MEMBER", "names beginning with super_ are reserved (16.3)", m)
        self.given = {m: v for m, v in written.items() if isinstance(v, str)}
        formulas = {m: self.applying_from(m, v) for m, v in written.items() if not isinstance(v, str)}
        inherited = {m for m, h in self.given.items() if h == self.method(0, m)}
        self.bodies, self.own, self.reached = {}, set(), set()
        if any(self.method(0, m) and m not in inherited for m in written):
            self.load()
        while True:  # a formula that comes to the parent's function is inherited, and overrides nothing
            self.follow({m for m in written if m not in inherited})
            sigs = {m: v["signature"] for m, v in formulas.items() if m not in inherited}
            sigs.update({m: self.bodies[(0, m)][0] for m in self.rebuilt()})
            made = {m: self.compile(m, v["formula"], v["signature"], sigs, False)
                    for m, v in formulas.items() if m not in inherited}
            same = {m for m, d in made.items() if canon.function_hash(d) == self.method(0, m)}
            if not same:
                break
            inherited |= same
        self.check_final()
        # The super_ methods: those the class's own methods read, and those they read in turn.
        order = (self.up[0][1]["order"] if self.up else []) + self.source["order"]
        wanted, rewrite = [], {}
        for m in sorted(self.own):
            d = made.get(m) or self.by_hash.get(self.given.get(m))
            if d is None or d["code"]["lang"] != "formula":
                continue
            ast, targets = self.stored_ast(d, f"{self.name}/{m}", self.known(sigs)[2]), []
            for r in reads(ast):
                k, base = split(r["fn"].rpartition("/")[2])
                t = self.pinned(r, 0) if "fn_hash" in r else ("super", k - 1, base) if k and r["fn"].startswith(
                    self.name + "/") else None
                if t is not None and set(self.keys(*t[1:])) <= set(order) and own_object(r, self.keys(*t[1:])):
                    targets.append((r, t))
            hit = [(r, t) for r, t in targets if self.replaced(t)]
            if m in self.given and any("fn_hash" in r for r, _ in hit):
                fail("E_CLASS_METHOD", f"{m}, given by its hash, reads super as the parent has it (16.3)", m)
            wanted += [t[1:] for _, t in hit]
            if m in made and hit:
                rewrite[m] = self.as_seen(ast, targets)
        for m in self.rebuilt():
            wanted += [t[1:] for _, t in self.bodies[(0, m)][2] if t[0] == "super" and self.replaced(t)]
        copies = set()
        while wanted:
            at = wanted.pop()
            if at in self.bodies and at not in copies:
                copies.add(at)
                wanted += [t[1:] for _, t in self.bodies[at][2] if t[0] == "super" and self.replaced(t)]
        sigs.update({seen_as(*at): self.bodies[at][0] for at in copies})
        for m, body in rewrite.items():
            made[m] = self.compile(m, body, made[m]["signature"], sigs, True)
        from_parent = {}
        for m, at in [(m, (0, m)) for m in self.rebuilt()] + [(seen_as(*at), at) for at in sorted(copies)]:
            sig, ast, targets = self.bodies[at]
            made[m] = self.compile(m, self.as_seen(ast, targets), sig, sigs, True)
            if self.read_as(*at) is None:
                canon.fail("E_CLASS_PARENT", f"no class name is bound to the class that defines {at[1]}", "$.parent")
            from_parent[m] = self.read_as(*at)
        # A method written with exactly that text is the same function (16.8).
        for m in sorted(self.own & set(made)):
            if (0, m) in self.reached and self.read_as(0, m) is not None:
                sig, ast, targets = self.bodies[(0, m)]
                if made[m]["code"]["body"].strip() == self.as_seen(ast, targets).strip() and made[m]["signature"] == sig:
                    from_parent[m] = self.read_as(0, m)
        self.check_circles(made)
        flat = self.define(made)
        return {"methods": made, "flattened": flat, "from_parent": from_parent}

    def applying_from(self, m, v):
        """An override with a day it applies from (16.3): super.m for an earlier day of the argument marked view."""
        if "applies_from" not in v:
            return v
        args, day = v["signature"]["args"], v["applies_from"]
        marked = [k for k in args if args[k].get("view") and args[k]["type"] in ("date", "month", "year")]
        if len(marked) != 1:
            fail("E_CLASS_METHOD", "applies_from needs exactly one argument marked view that is a day", m)
        ty = args[marked[0]]["type"]
        try:
            canon.check_lexical(ty, day, "$")
        except canon.DatumeshError:
            fail("E_CLASS_METHOD", f"applies_from {day} is no {ty}", m)
        F.parse(v["formula"])
        day = {"date": day, "month": f"month_of({day}-01)", "year": f"year_of({day}-01-01)"}[ty]
        keys = (self.up[0][1]["order"] if self.up else []) + self.source["order"]
        given = ", ".join(f"{k}: {k}" for k in args if k not in keys)
        return dict(v, formula=f"if {marked[0]} < {day} then super.{m}({given}) else (\n{v['formula']}\n)")

    def check_final(self):
        parent = self.up[0][1] if self.up else {}
        closed = {m for m in parent.get("methods", {}) if "final" in parent and m not in parent.get("open", [])}
        hit = sorted(set(self.rebuilt()) & closed)
        if hit and not self.own & closed:  # an override of its own is define_class's to refuse
            fail("E_CLASS_FINAL", f"{hit[0]} reads an overridden method and the final parent does not open it", hit[0])

    def check_circles(self, made):
        """Methods that read each other in a circle in which every read leaves every argument unchanged (16.3). With an
        argument changed on the way a circle may end; a method that reads itself is judged where it is written."""
        bodies = dict({m: self.by_hash[h] for m, h in self.given.items() if m in self.own and h in self.by_hash}, **made)
        known = {f"{self.name}/{m}": d for m, d in bodies.items()}
        after = {}
        for m, d in bodies.items():
            after[m] = set()
            for r in reads(self.stored_ast(d, f"{self.name}/{m}", known)) if d["code"]["lang"] == "formula" else ():
                cls, _, to = r["fn"].rpartition("/")
                if cls == self.name and to != m and "fn_hash" not in r and own_object(r, r["args"]):
                    after[m].add(to)

        def reached(m):
            seen, todo = set(), [m]
            while todo:
                new = after.get(todo.pop(), set()) - seen
                seen |= new
                todo += new
            return seen
        reach = {m: reached(m) for m in after}
        for m in sorted(made):  # a circle of methods all given by their hashes is not this define's
            if m in reach[m]:
                circle = sorted(n for n in reach[m] if m in reach.get(n, ()))
                fail("E_CLASS_METHOD", f"the methods {circle} read each other in a circle (16.3)", circle[0])

    def define(self, made):
        source = dict(self.source, methods=dict(self.given, **{m: canon.function_hash(d) for m, d in made.items()}))
        env = {"functions": list(self.by_hash.values()) + list(made.values()), "classes": self.held,
               "generated": [m for m in made if split(m)[0]]}
        return canon.define_class(self.name, source, env)


def define_subclass(name, source, env):
    """{"methods": {method: descriptor made}, "flattened": descriptor, "from_parent": {method: the parent's}}."""
    return Define(name, source, env).run()


def run_vector(vec):
    try:
        got = define_subclass(vec["name"], canon.parse_json(canon.vector_input(vec)), vec["env"])
    except F.FormulaError as e:
        return {"error": e.code, "detail": str(e)}
    return {"flattened": canon.jcs(got["flattened"]).decode(), "class_hash": canon.class_hash(got["flattened"]),
            "from_parent": got["from_parent"],
            "methods": {m: {"body": d["code"]["body"], "fn_hash": canon.function_hash(d), "inputs": d["inputs"]}
                        for m, d in got["methods"].items()}}
