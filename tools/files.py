#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The reference checker of a host of plain files (SPEC.md 9.10, spec-0.7.1) and of the reference mesh's
E_KEY_NOT_HELD body (5.6, spec-0.7.1). A test tool, like tools/canon.py, which it builds on.

- resolve_files(host, env): the files document, with the key document (9.10 steps 1-6).
- resolve_host(host, env): a client that knows both documents: the mesh document first, the files document when
  the mesh document's retrieval answers 404.
- check_bindings, check_versions_page, check_members_page, check_catalog: the index files and the catalogue.
- pick(...): the version a reader takes from a versions file for an asof (the 5.5 ok rule), verified by section 10.
- check_key_not_held(status, body): the 404 body of the convenience routes.

Every failure of a files document, an index file or the catalogue is E_FILES_DOC; a receipt that fails section 10 is
reported with that section's code. The body of E_KEY_NOT_HELD fails with E_ENVELOPE.
"""

import re

import canon


def fail(code, detail, path="$"):
    canon.fail(code, detail, path)  # through the module, so that tools/canon.py run as a script can bind it

FILES_MEMBERS = {  # member -> its placeholders, each exactly once (9.10)
    "bindings": ("name",), "blob": ("sha256",), "catalog": (), "descriptor": ("hash",),
    "manifest": ("slice_id", "members_hash"), "members": ("name",), "receipt": ("hash",), "versions": ("cell_id",),
}
FILES_REQUIRED = ("bindings", "descriptor", "receipt", "versions")
PAGE = 1000  # entries per page of a versions or members file (9.10)
HELD_MAX = 64  # values in E_KEY_NOT_HELD's held (5.6)
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _files_error(fn):
    """Report every failure inside fn as E_FILES_DOC (the index files and the catalogue, 9.10)."""
    return canon._as_error("E_FILES_DOC")(fn)


def _parse(text, what, integers=False):
    try:
        data = text.encode("utf-8") if isinstance(text, str) else text
        return canon.parse_json(data, keep_integer_text=integers)
    except canon.DatumeshError:
        fail("E_FILES_DOC", f"the {what} is not strict JSON")


def _url(value, host, path):
    """A URL of a files host: on the host (https://<host>/...), or for an unrooted host a loopback URL (9.6)."""
    try:
        return canon._mesh_url(value, host, path)
    except canon.DatumeshError as e:
        fail("E_FILES_DOC", e.detail, path)


def _instant(value, path):
    if not isinstance(value, str):
        fail("E_FILES_DOC", "an instant", path)
    canon.check_instant(value, path)


def _hex64(value, path):
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        fail("E_FILES_DOC", "64 lowercase hex digits", path)


# ---------------------------------------------------------------------------
# The files document (9.10)


def resolve_files(host, env):
    """A files host: its key document and its files document (9.10).

    env: {"keys": <https env of /.well-known/datumesh.json>, "files": <https env of
    /.well-known/datumesh-files.json>}. Returns {"files", "host", "proto"} with the known members only, or raises
    E_KEY_UNAVAILABLE, E_KEY_DOC or E_FILES_DOC."""
    key_text = canon._retrieved(env.get("keys"), "E_KEY_UNAVAILABLE", "E_KEY_DOC")  # 1. the key document (9.3)
    files_text = canon._retrieved(env.get("files"), "E_FILES_DOC", "E_FILES_DOC")  # 2. the files document
    try:  # 3. both strict JSON
        keydoc = canon.parse_json(key_text.encode("utf-8") if isinstance(key_text, str) else key_text)
    except canon.DatumeshError:
        fail("E_KEY_DOC", "the key document is not strict JSON")
    doc = _parse(files_text, "files document")
    if not isinstance(doc, dict):
        fail("E_FILES_DOC", "the files document is an object")
    # 4. the two documents describe the same host (as 9.6 step 4)
    key_side = keydoc if isinstance(keydoc, dict) else {}
    if isinstance(key_side.get("host"), str) and key_side["host"] != host:
        fail("E_FILES_DOC", "the key document names another host", "$.host")
    if doc.get("host") != host:
        fail("E_FILES_DOC", "the files document names another host", "$.host")
    if doc.get("proto") != canon.PROTO:
        fail("E_FILES_DOC", "the files document's proto is not datumesh/1", "$.proto")
    if isinstance(key_side.get("proto"), str) and key_side["proto"] != canon.PROTO:
        fail("E_FILES_DOC", "the key document and the files document disagree on proto", "$.proto")
    canon.parse_key_doc(key_text, host)  # 5. the key document's own rules (9.2): E_KEY_DOC
    # 6. the members of files; unknown members are ignored, at the top level and in files
    files = doc.get("files")
    if not isinstance(files, dict):
        fail("E_FILES_DOC", "files is an object", "$.files")
    for name in FILES_REQUIRED:
        if name not in files:
            fail("E_FILES_DOC", f"the member {name} is required", f"$.files.{name}")
    origins, known = [], {}
    for name in sorted(files):
        if name not in FILES_MEMBERS:
            continue
        value, path = files[name], f"$.files.{name}"
        origin = _url(value, host, path)
        if origins and origin != origins[0]:
            fail("E_FILES_DOC", f"every URL of the document has one origin, {origins[0]}", path)
        origins.append(origin)
        rest = value
        for placeholder in FILES_MEMBERS[name]:
            if rest.count("{" + placeholder + "}") != 1:
                fail("E_FILES_DOC", f"{name} has {{{placeholder}}} exactly once", path)
            rest = rest.replace("{" + placeholder + "}", "")
        if "{" in rest or "}" in rest:
            fail("E_FILES_DOC", f"{name} has no braces but its placeholders {FILES_MEMBERS[name]}", path)
        known[name] = value
    return {"files": known, "host": host, "proto": canon.PROTO}


def resolve_host(host, env):
    """A client that knows both documents (9.10): the mesh document first; the files document only when the mesh
    document's retrieval answers 404, and then a files document not retrieved is E_MESH_DOC (the host serves
    neither). env: {"keys", "mesh", "files"}. Returns ("mesh", resolve_mesh's result) or ("files", resolve_files's)."""
    https = (env.get("mesh") or {}).get("https") or {"status": "error"}
    status = https.get("status")
    if isinstance(status, int) and not isinstance(status, bool) and status == 404:
        canon._retrieved(env.get("keys"), "E_KEY_UNAVAILABLE", "E_KEY_DOC")
        canon._retrieved(env.get("files"), "E_MESH_DOC", "E_MESH_DOC")
        return "files", resolve_files(host, env)
    return "mesh", canon.resolve_mesh(host, env)


# ---------------------------------------------------------------------------
# Index files (9.10)


@_files_error
def check_bindings(text, name, asof=None):
    """A bindings file of `name`; returns the binding open at `asof` ({fn_hash | class_hash, since, until?}, known
    members only) or None, or None when no asof is given."""
    doc = _parse(text, "bindings file")
    if not isinstance(doc, dict) or doc.get("name") != name:
        fail("E_FILES_DOC", "a bindings file is an object naming its name", "$.name")
    canon.check_function_name(name, "$.name")
    entries = doc.get("bindings")
    if not isinstance(entries, list):
        fail("E_FILES_DOC", "bindings is an array", "$.bindings")
    known = []
    for i, e in enumerate(entries):
        p = f"$.bindings[{i}]"
        if not isinstance(e, dict) or ("fn_hash" in e) == ("class_hash" in e):
            fail("E_FILES_DOC", "a binding has exactly one of fn_hash and class_hash", p)
        h = "fn_hash" if "fn_hash" in e else "class_hash"
        _hex64(e[h], f"{p}.{h}")
        _instant(e.get("since"), f"{p}.since")
        entry = {h: e[h], "since": e["since"]}
        if "until" in e:
            _instant(e["until"], f"{p}.until")
            if e["until"] <= e["since"]:
                fail("E_FILES_DOC", "until is later than since", f"{p}.until")
            entry["until"] = e["until"]
        if known:
            before = known[-1]
            if e["since"] <= before["since"]:
                fail("E_FILES_DOC", "bindings are strictly ascending by since", f"{p}.since")
            if "until" in before and e["since"] < before["until"]:
                fail("E_FILES_DOC", "a binding starts at or after the close of the one before", f"{p}.since")
        known.append(entry)
    if asof is None:
        return None
    open_ = [e for e in known if e["since"] <= asof]
    if not open_ or ("until" in open_[-1] and open_[-1]["until"] <= asof):
        return None
    return open_[-1]


def _next(doc, host, count, path="$"):
    if "next" in doc:
        _url(doc["next"], host, f"{path}.next")
        if count != PAGE:
            fail("E_FILES_DOC", f"a page with next holds exactly {PAGE} entries", f"{path}.next")


@_files_error
def check_versions_page(text, cell_id, host):
    """One page of a versions file of the cell `cell_id` on `host`; returns the parsed page."""
    doc = _parse(text, "versions file")
    if not isinstance(doc, dict) or not isinstance(doc.get("cell"), dict):
        fail("E_FILES_DOC", "a versions file is an object with a cell", "$.cell")
    canon.shape_cell(doc["cell"], "$.cell")
    canon.check_cell(doc["cell"], "$.cell")
    if "fn_hash" not in doc["cell"] or canon.cell_id(doc["cell"]) != cell_id:
        fail("E_FILES_DOC", "the file's cell is not the cell requested", "$.cell")
    versions = doc.get("versions")
    if not isinstance(versions, list) or len(versions) > PAGE:
        fail("E_FILES_DOC", f"versions is an array of at most {PAGE} entries", "$.versions")
    previous = None
    for i, v in enumerate(versions):
        p = f"$.versions[{i}]"
        if not isinstance(v, dict):
            fail("E_FILES_DOC", "a version is an object", p)
        _instant(v.get("tx"), f"{p}.tx")
        _instant(v.get("asof"), f"{p}.asof")
        _hex64(v.get("receipt"), f"{p}.receipt")
        if v["asof"] < v["tx"]:
            fail("E_FILES_DOC", "tx <= asof (8.2)", p)
        key = (v["tx"], v["receipt"])
        if previous is not None and key <= previous:
            fail("E_FILES_DOC", "versions are strictly ascending by tx, then receipt hash", p)
        previous = key
    _next(doc, host, len(versions))
    return doc


@_files_error
def check_members_page(text, name, host):
    """One page of a members file of the function `name` on `host`; returns the parsed page."""
    doc = _parse(text, "members file")
    if not isinstance(doc, dict) or doc.get("name") != name:
        fail("E_FILES_DOC", "a members file is an object naming its function", "$.name")
    canon.check_function_name(name, "$.name")
    _hex64(doc.get("fn_hash"), "$.fn_hash")
    ns, fn = name.rsplit("/", 1)
    members = doc.get("members")
    if not isinstance(members, list) or len(members) > PAGE:
        fail("E_FILES_DOC", f"members is an array of at most {PAGE} entries", "$.members")
    previous = None
    for i, m in enumerate(members):
        p = f"$.members[{i}]"
        if not isinstance(m, dict):
            fail("E_FILES_DOC", "a member is an object", p)
        _hex64(m.get("cell_id"), f"{p}.cell_id")
        canon.shape_args(m.get("args"), f"{p}.args")
        canon.check_args(m["args"], f"{p}.args")
        if any(a == "*" for a in m["args"].values()):
            fail("E_FILES_DOC", "a member's arguments are bound (no slice marker)", f"{p}.args")
        cell = {"args": m["args"], "fn": fn, "fn_hash": doc["fn_hash"], "ns": ns}
        if canon.cell_id(cell) != m["cell_id"]:
            fail("E_FILES_DOC", "cell_id is the id of the member's cell (4.4)", f"{p}.cell_id")
        if previous is not None and m["cell_id"] <= previous:
            fail("E_FILES_DOC", "members are strictly ascending by cell id", p)
        previous = m["cell_id"]
    _next(doc, host, len(members))
    return doc


CATALOG_KINDS = ("class", "function")


@_files_error
def check_catalog(text, host):
    """The publisher's catalogue (9.10) of `host`: {host, proto, generated, entries}; integers as 5.5 writes them."""
    doc = _parse(text, "catalogue", integers=True)
    if not isinstance(doc, dict) or doc.get("host") != host:
        fail("E_FILES_DOC", "a catalogue is an object naming the host it was fetched from", "$.host")
    if doc.get("proto") != canon.PROTO:
        fail("E_FILES_DOC", "proto is datumesh/1", "$.proto")
    _instant(doc.get("generated"), "$.generated")
    entries = doc.get("entries")
    if not isinstance(entries, list):
        fail("E_FILES_DOC", "entries is an array", "$.entries")
    previous = None
    for i, e in enumerate(entries):
        p = f"$.entries[{i}]"
        if not isinstance(e, dict):
            fail("E_FILES_DOC", "an entry is an object", p)
        for k in ("name", "kind", "publisher", "cells"):
            if k not in e:
                fail("E_FILES_DOC", f"an entry has {k}", p)
        if not isinstance(e["name"], str):
            fail("E_FILES_DOC", "name is a full function name", f"{p}.name")
        canon.check_function_name(e["name"], f"{p}.name")
        if e["name"].split("/")[0] != host or e["publisher"] != host:
            fail("E_FILES_DOC", "an entry is a name under the catalogue's host, which is its publisher", p)
        if e["kind"] not in CATALOG_KINDS:
            fail("E_FILES_DOC", "kind is function or class", f"{p}.kind")
        if not canon._seconds(e["cells"]):
            fail("E_FILES_DOC", "cells is a non-negative integer (5.5)", f"{p}.cells")
        for k in ("label", "description"):
            if k in e:
                if not isinstance(e[k], str) or not 1 <= len(e[k].encode("utf-8")) <= canon.LIMITS["string"]:
                    fail("E_FILES_DOC", f"{k} is a string of 1 to 1024 bytes", f"{p}.{k}")
                canon.check_text(e[k], f"{p}.{k}", "string")
        if "facets" in e:
            canon.check_facets(e["facets"], f"{p}.facets")
        if previous is not None and e["name"] <= previous:
            fail("E_FILES_DOC", "entries are strictly ascending by name", f"{p}.name")
        previous = e["name"]
    return doc


# ---------------------------------------------------------------------------
# As-of picks (9.10): the version the 5.5 ok rule picks, from the versions file


def pick(pages, cell_id, host, asof, receipts, keyenv):
    """The version of the cell `cell_id` a reader takes from the pages of its versions file, in order, for `asof`
    (None: the latest in the files). Returns {"outcome": "ok" | "not_covered", "picked": <receipt hash> | None}.

    The picked receipt is obtained from `receipts` (hash -> JSON text) and verified by section 10 with `keyenv`, the
    key document alone; its hash, cell, tx and asof must be the entry's (E_FILES_DOC)."""
    entries = []
    for i, text in enumerate(pages):
        page = check_versions_page(text, cell_id, host)
        if ("next" in page) == (i == len(pages) - 1):
            fail("E_FILES_DOC", "every page but the last has next, and the last has none", f"$[{i}].next")
        if entries and page["versions"] and (page["versions"][0]["tx"], page["versions"][0]["receipt"]) <= \
                (entries[-1]["tx"], entries[-1]["receipt"]):
            fail("E_FILES_DOC", "versions are strictly ascending across pages", f"$[{i}].versions")
        entries += page["versions"]
    seen = [e for e in entries if asof is None or (e["tx"] <= asof and e["asof"] <= asof)]
    if not seen:
        return {"outcome": "not_covered", "picked": None}
    entry = seen[-1]
    text = receipts.get(entry["receipt"])
    if text is None:
        fail("E_FILES_DOC", "the versions file names a receipt the host does not serve", "$.receipt")
    result = canon.verify_receipt(text.encode("utf-8"), keyenv)  # section 10, through step 6: the key document alone
    if result["hash"] != entry["receipt"]:
        fail("E_FILES_DOC", "the receipt served has another hash than the entry's", "$.receipt")
    r = canon.parse_json(text.encode("utf-8"))
    if canon.cell_id(r["cell"]) != cell_id or r["tx"] != entry["tx"] or r["asof"] != entry["asof"]:
        fail("E_FILES_DOC", "the receipt's cell, tx and asof are the entry's", "$.receipt")
    return {"outcome": "not_covered" if "withdrawn" in r else "ok", "picked": entry["receipt"]}


# ---------------------------------------------------------------------------
# E_KEY_NOT_HELD (5.6, spec-0.7.1): the reference mesh's convenience routes


@canon._as_error("E_ENVELOPE")
def check_key_not_held(status, body):
    """The 404 body of a convenience route for a bound string key value with no member at any date:
    exactly {outcome: not_covered, error: E_KEY_NOT_HELD, arg, value, held}."""
    if isinstance(status, bool) or not isinstance(status, int) or status != 404:
        fail("E_ENVELOPE", "E_KEY_NOT_HELD is answered with 404", "$")
    doc = canon.parse_json(body.encode("utf-8") if isinstance(body, str) else body)
    canon._shape_object(doc, ("arg", "error", "held", "outcome", "value"), (), "$")
    if doc["outcome"] != "not_covered" or doc["error"] != "E_KEY_NOT_HELD":
        fail("E_ENVELOPE", "outcome not_covered, error E_KEY_NOT_HELD", "$")
    if not isinstance(doc["arg"], str):
        fail("E_ENVELOPE", "arg is an argument name", "$.arg")
    canon.check_arg_name(doc["arg"], "$.arg")
    if not isinstance(doc["value"], str):
        fail("E_ENVELOPE", "value is the string asked for", "$.value")
    canon.check_text(doc["value"], "$.value", "string")
    held = doc["held"]
    if not isinstance(held, list) or len(held) > HELD_MAX or not all(isinstance(h, str) for h in held):
        fail("E_ENVELOPE", f"held is an array of at most {HELD_MAX} strings", "$.held")
    for i, h in enumerate(held):
        canon.check_text(h, f"$.held[{i}]", "string")
        if i and h <= held[i - 1]:
            fail("E_ENVELOPE", "held is strictly ascending in key order (code points)", f"$.held[{i}]")
    return doc
