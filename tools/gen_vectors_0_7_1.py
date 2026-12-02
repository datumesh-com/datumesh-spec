#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""spec-0.7.1 vectors (SPEC.md section 11 vector format), written tests-first.

CONTRACT-spec-0.7.1.md S1 (E_LISTED_ELSEWHERE), S2 (listed members in find and describe; unknown members ignored),
S4 (a job answer reused for a repeated request), S7 (a host of plain files, 9.10: the files document, the bindings,
versions and members files, as-of picks and the catalogue) and S8 (E_KEY_NOT_HELD, the reference mesh's convenience
routes). S3 is client behaviour and has no vector; S5 (step 7.5 exact) moved to spec-0.8 and has none (D132).

Every receipt is signed with the vector keys of tools/gen_vectors.py (seed SHA-256 of `datumesh test vector key:
<name>`): the files host files.example.net signs with the key `files-2020`, valid from 2020-01-01, and every receipt
verifies by section 10 with that host's key document alone.

Files written under vectors/: new ones only.

    python3 tools/gen_vectors_0_7_1.py        # write the vectors
    python3 -c "import gen_vectors_0_7_1"      # (from tools/) build them in memory: VECTORS

Choices the contract leaves open are listed in tests/test_spec_0_7_1.py (the module docstring) and in SPEC.md 13
(D126 to D132).
"""

import datetime as _dt
import hashlib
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
PREFIX = "spec-0.7.1: "

text = gv.text
S, N, D = gv.S, gv.N, gv.D
ASOF = gv.ASOF
cell_id = canon.cell_id


def add(id_, kind, description, input=None, error=None, **extra):
    vec = {"id": id_, "kind": kind, "description": PREFIX + description, "valid": error is None}
    if input is not None:
        vec["input"] = input
    vec.update(extra)
    if error is not None:
        vec["error"] = error
    VECTORS.append(vec)


def compact(obj):
    """Large index files are written compactly (member order still reversed, as text() does)."""
    return json.dumps(gv.messy(obj), separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------------------
# S1: E_LISTED_ELSEWHERE (5.5). The asking mesh lists source.example.org/bank_rate from source.example.org.

SOURCE = "source.example.org"
LISTED_NAME = f"{SOURCE}/bank_rate"
BANK_RATE_HASH = hashlib.sha256(b"spec-0.7.1 vector: the listed descriptor of source.example.org/bank_rate").hexdigest()
LISTED_CELL = {"args": {"date": D("2026-11-20")}, "fn": "bank_rate", "fn_hash": BANK_RATE_HASH, "ns": SOURCE}
LISTED_REQUEST = {"asof": "2026-11-30T12:00:00.000000Z", "cell_id": cell_id(LISTED_CELL)}
LISTED_SLICE = {"args": {"date": "*"}, "fn": "bank_rate", "fn_hash": BANK_RATE_HASH, "ns": SOURCE}
LISTED_SLICE_REQUEST = {"asof": "2026-11-30T12:00:00.000000Z", "slice_id": canon.slice_id(LISTED_SLICE)}


def listed(**over):
    env = {"error": "E_LISTED_ELSEWHERE", "mesh": f"https://{SOURCE}", "name": LISTED_NAME, "outcome": "not_covered"}
    env.update(over)
    return {k: v for k, v in env.items() if v is not None}


def envelope(id_, why, env, status, error=None, request=None, **extra):
    add(id_, "envelope", why, text(env), error, status=status, keys=gv.ALL_KEYS,
        request=request if request is not None else LISTED_REQUEST, **extra)


envelope("envelope/not-covered-listed-elsewhere", "A read of a name this mesh lists from another mesh (S1): "
         "not_covered, 404, E_LISTED_ELSEWHERE, with `mesh` (the origin of the name's host) and `name`, so that a "
         "client can read it there. It is never a verification result.", listed(), 404, outcome="not_covered")
envelope("envelope/not-covered-listed-elsewhere-pinned", "A pinned read of a listed name: the pin echo of 5.5 step "
         "3a holds as for any not_covered (fn_hash equals the pin).", listed(fn_hash=BANK_RATE_HASH), 404,
         request=LISTED_REQUEST | {"fn_hash": BANK_RATE_HASH}, outcome="not_covered")
envelope("envelope/slice-listed-elsewhere", "The slice endpoint (5.6) answers a listed name as /cell does: "
         "not_covered with E_LISTED_ELSEWHERE, `mesh` and `name`.", listed(), 404, request=LISTED_SLICE_REQUEST,
         outcome="not_covered")
envelope("envelope/not-covered-listed-elsewhere-unrooted", "A listed name under an unrooted host (2.5): `mesh` may be "
         "a loopback origin, by the loopback rule of 9.6.",
         listed(mesh="http://127.0.0.1:8081", name="source.local.invalid/bank_rate"), 404, outcome="not_covered")

for name, env, status, request, why in [
    ("listed-elsewhere-no-mesh", listed(mesh=None), 404, None, "E_LISTED_ELSEWHERE carries `mesh`."),
    ("listed-elsewhere-no-name", listed(name=None), 404, None, "E_LISTED_ELSEWHERE carries `name`."),
    ("listed-elsewhere-mesh-other-host", listed(mesh="https://other.example.org"), 404, None,
     "`mesh` is the origin of the listed name's host, not any host."),
    ("listed-elsewhere-mesh-path", listed(mesh=f"https://{SOURCE}/"), 404, None,
     "`mesh` is an origin, https://<host>, with no path (not even `/`)."),
    ("listed-elsewhere-mesh-http", listed(mesh=f"http://{SOURCE}"), 404, None,
     "A rooted host's origin is https: http is refused, as in 9.6."),
    ("listed-elsewhere-mesh-loopback-rooted", listed(mesh="http://127.0.0.1:8081"), 404, None,
     "A loopback origin only for an unrooted host's name (9.6)."),
    ("listed-elsewhere-name-not-a-name", listed(name="source.example.org"), 404, None,
     "`name` is a full function name (2.3): a host alone is not one."),
    ("listed-elsewhere-mesh-with-name-unbound", {"error": "E_NAME_UNBOUND", "mesh": f"https://{SOURCE}",
                                                  "name": LISTED_NAME, "outcome": "not_covered"}, 404, None,
     "`mesh` and `name` belong to E_LISTED_ELSEWHERE only."),
    ("listed-elsewhere-in-error", listed(outcome="error"), 500, None,
     "E_LISTED_ELSEWHERE is a not_covered answer, never an error envelope's."),
    ("listed-elsewhere-status-200", listed(), 200, None, "not_covered is answered with 404 (5.5 step 3)."),
    ("listed-elsewhere-with-receipt", listed(receipt=gv.R_FX, trust="primary", reason="A reason."), 404, None,
     "A listed name has no receipt here: E_LISTED_ELSEWHERE does not go with a receipt."),
]:
    envelope(f"invalid/envelope-{name}", why, env, status, "E_ENVELOPE", request=request)

# ---------------------------------------------------------------------------
# S2: listed members in describe (16.8) and find (9.6); unknown members are ignored.

FX_SIG = gv.FX["signature"]
LISTED_FN = f"{SOURCE}/fx_rate"


def function_answer(**over):
    doc = {"args": FX_SIG["args"], "fn": LISTED_FN, "fn_hash": gv.FX_HASH, "kind": "function",
           "returns": FX_SIG["returns"], "description": "The reference rate: units of quote per unit of base.",
           "last_seen": "2026-11-30", "listed": True, "mesh": f"https://{SOURCE}", "publisher": SOURCE}
    doc.update(over)
    return {k: v for k, v in doc.items() if v is not None}


def describe(id_, why, doc, error=None, **extra):
    add(id_, "describe", why, text(doc), error, **extra)


def find_result(id_, why, doc, error=None):
    add(id_, "find-result", why, text(doc), error)


HELD = {"functions": [gv.FX]}
describe("describe/function-listed", "A function answer of a name this mesh lists from another (S2): `listed` true, "
         "`mesh` the origin of the name's host, `publisher` that host and `last_seen` a date; the descriptor's args "
         "and returns are checked against the held descriptor as for any function answer.", function_answer(), **HELD)
describe("describe/function-not-listed", "The same answer for a name this mesh holds: no `listed`, `mesh` or "
         "`last_seen` (they are absent on a name the mesh holds).",
         function_answer(fn="rates.example.org/fx_rate", publisher="rates.example.org", listed=None, mesh=None,
                         last_seen=None), **HELD)
UNKNOWN = {"x_rank": 3, "score": "0.93", "served_by": {"region": "eu"}}
describe("describe/function-unknown-member", "A client ignores a member of a function answer that this "
         "specification does not define (S2): unknown members of any JSON type are not checked.",
         function_answer(**UNKNOWN), **HELD)
CLASS_VEC = json.loads((OUT / "describe" / "class.json").read_text(encoding="utf-8"))
describe("describe/class-unknown-member", "A client ignores a member of a class answer that this specification does "
         "not define (S2); the rest is checked as before (describe/class plus unknown members).",
         dict(json.loads(CLASS_VEC["input"]), **UNKNOWN), classes=CLASS_VEC["classes"])
describe("invalid/describe-function-listed-false", "`listed` is true when present: false is refused (a held name "
         "has no `listed`).", function_answer(listed=False, mesh=None, last_seen=None), "E_DESCRIBE")
describe("invalid/describe-function-listed-string", "`listed` is the JSON true, not a string.",
         function_answer(listed="true"), "E_DESCRIBE")
describe("invalid/describe-function-listed-no-mesh", "A listed answer carries `mesh`.", function_answer(mesh=None),
         "E_DESCRIBE")
describe("invalid/describe-function-listed-no-publisher", "A listed answer carries `publisher`.",
         function_answer(publisher=None), "E_DESCRIBE")
describe("invalid/describe-function-listed-no-last-seen", "A listed answer carries `last_seen`.",
         function_answer(last_seen=None), "E_DESCRIBE")
describe("invalid/describe-function-listed-mesh-other-host", "`mesh` is the origin of the name's host.",
         function_answer(mesh="https://rates.example.org"), "E_DESCRIBE")
describe("invalid/describe-function-listed-last-seen-instant", "`last_seen` is a date (3.2), not an instant.",
         function_answer(last_seen="2026-11-30T00:00:00.000000Z"), "E_DESCRIBE")
describe("invalid/describe-function-mesh-without-listed", "`mesh` and `last_seen` are given with `listed` only.",
         function_answer(listed=None), "E_DESCRIBE")
describe("invalid/describe-class-listed", "`listed` is defined for function answers and find results: in a class "
         "answer it is a member of another kind, and is refused (only members no answer defines are ignored).",
         dict(json.loads(CLASS_VEC["input"]), listed=True), "E_DESCRIBE", classes=CLASS_VEC["classes"])


def find_doc(**over):
    doc = {"description": "The reference rate: units of quote per unit of base.", "fn": LISTED_FN,
           "last_seen": "2026-11-30", "listed": True, "mesh": f"https://{SOURCE}", "publisher": SOURCE}
    doc.update(over)
    return {k: v for k, v in doc.items() if v is not None}


find_result("describe/find-result-listed", "A find result of a listed name (S2): `listed`, `mesh`, `publisher` and "
            "`last_seen`; it has no cell or slice link on this mesh. A client presents it as held elsewhere, naming "
            "the mesh, and reads the name from that mesh.", find_doc())
find_result("describe/find-result-unknown-member", "A client ignores the members of a find result it does not know "
            "(S2); the rest of a result is the mesh's (9.6).", find_doc(**UNKNOWN))
find_result("invalid/describe-find-result-listed-mesh-other-host", "A listed result's `mesh` is the origin of the "
            "host of its `fn`.", find_doc(mesh="https://datumesh.example"), "E_DESCRIBE")
find_result("invalid/describe-find-result-listed-no-mesh", "A listed result carries `mesh`.", find_doc(mesh=None),
            "E_DESCRIBE")
find_result("invalid/describe-find-result-listed-no-fn", "A listed result names its function (`fn`), so that its "
            "`mesh` can be checked.", find_doc(fn=None), "E_DESCRIBE")
find_result("invalid/describe-find-result-last-seen-without-listed", "`last_seen` without `listed`.",
            find_doc(listed=None, mesh=None), "E_DESCRIBE")

# ---------------------------------------------------------------------------
# S4: jobs (5.5). A mesh may answer a request that matches a running job with that job.

JOB = "7d3e9b1c5a2f48e6b0c4d8a1f3e5b7c9"
FX_REQUEST = {"asof": ASOF, "cell_id": cell_id(gv.FX_CELL)}


def pending(request, job=JOB):
    return {"estimate_seconds": 4, "job": job, "outcome": "pending", "poll": f"https://mesh.example/jobs/{job}",
            "request": request}


add("envelope/pending-reused-for-repeat", "envelope", "A client that lost a pending answer and sends the same /cell "
    "request again (the same cell id, asof and pin) may be answered with the job already running (S4): the echoed "
    "request is the one made, so the answer binds as any pending one (5.5 step 3a). A client that holds the poll URL "
    "follows it and does not resend.", text(pending(FX_REQUEST)), status=202, keys=gv.ALL_KEYS, request=FX_REQUEST,
    outcome="pending")
add("envelope/job-result-reused-for-named-asof", "envelope", "A request with a named asof that matches a completed "
    "job may be answered with that job's envelope while the mesh keeps it (S4): it is bound to the request as any "
    "/cell answer (step 5).", text({"outcome": "ok", "receipt": gv.R_FX, "trust": "primary"}), status=200,
    keys=gv.ALL_KEYS, request=FX_REQUEST, outcome="ok", trust="primary", receipt_hash=gv.H_FX)
add("invalid/envelope-pending-reused-other-asof", "envelope", "A job may be reused only for a request it matches: a "
    "job for the request without asof does not answer a request with one (the echo differs, E_ENVELOPE).",
    text(pending({"cell_id": FX_REQUEST["cell_id"]})), status=202, keys=gv.ALL_KEYS, request=FX_REQUEST,
    error="E_ENVELOPE")
add("invalid/envelope-pending-reused-other-pin", "envelope", "A job for a pinned request does not answer the "
    "unpinned one (the echo carries a pin the request did not).",
    text(pending(FX_REQUEST | {"fn_hash": gv.FX_HASH})), status=202, keys=gv.ALL_KEYS, request=FX_REQUEST,
    error="E_ENVELOPE")

# ---------------------------------------------------------------------------
# S8: E_KEY_NOT_HELD (5.6): the reference mesh's convenience routes (the CSV and Arrow forms of /slice and
# /x/interval). The JSON protocol /slice keeps answering an empty slice.

HELD_TENORS = ["10Y", "1Y", "20Y", "2Y", "30Y", "3M", "5Y", "6M", "7Y"]  # key order: by code point


def not_held(**over):
    doc = {"arg": "tenor", "error": "E_KEY_NOT_HELD", "held": HELD_TENORS, "outcome": "not_covered", "value": "10y"}
    doc.update(over)
    return {k: v for k, v in doc.items() if v is not None}


def key_not_held(id_, why, doc, status=404, error=None, raw=None):
    add(id_, "key-not-held", why, raw if raw is not None else text(doc), error, status=status)


key_not_held("key-not-held/body", "A convenience route (S8) asked for a bound string key value that has no member at "
             "any date (`tenor=10y`): 404 not_covered with E_KEY_NOT_HELD, the argument, the value asked and the "
             "values held, in key order.", not_held())
key_not_held("key-not-held/held-empty", "`held` lists the values found and may be empty.", not_held(held=[]))
key_not_held("key-not-held/held-64", "At most 64 held values.",
             not_held(held=[f"V{i:03d}" for i in range(64)]))
key_not_held("key-not-held/value-with-space", "`value` is the string asked for, as given (`10 Y`).",
             not_held(value="10 Y"))
for name, doc, status, why in [
    ("held-65", not_held(held=[f"V{i:03d}" for i in range(65)]), 404, "More than 64 held values."),
    ("held-unsorted", not_held(held=["1Y", "10Y"]), 404, "`held` is in key order (code points): 10Y before 1Y."),
    ("held-duplicate", not_held(held=["10Y", "10Y"]), 404, "`held` lists distinct values."),
    ("held-not-strings", not_held(held=[10]), 404, "`held` lists strings."),
    ("status-200", not_held(), 200, "E_KEY_NOT_HELD is answered with 404."),
    ("extra-member", not_held(hint="did you mean 10Y?"), 404, "The body has exactly its five members."),
    ("no-held", not_held(held=None), 404, "`held` is required."),
    ("arg-reserved", not_held(arg="asof"), 404, "`arg` is an argument name (2.4); asof is reserved."),
    ("outcome-error", not_held(outcome="error"), 404, "The outcome is not_covered."),
    ("value-not-nfc", not_held(value="é"), 404, "`value` is a string under the string rules (3.5)."),
]:
    key_not_held(f"invalid/key-not-held-{name}", why, doc, status, "E_ENVELOPE")

NOT_HELD_ENV = not_held()
envelope("invalid/envelope-key-not-held-at-cell", "E_KEY_NOT_HELD is a convenience route's code, carried by no "
         "protocol envelope: at /cell it is refused.", NOT_HELD_ENV, 404, "E_ENVELOPE", request=FX_REQUEST)
SLICE_FX = gv.FX_CELL | {"args": gv.FX_ARGS | {"date": "*"}}
envelope("invalid/envelope-key-not-held-at-slice", "The JSON protocol /slice keeps answering an empty slice for a key "
         "value that has no member (5.6): E_KEY_NOT_HELD there is refused.", NOT_HELD_ENV, 404, "E_ENVELOPE",
         request={"asof": ASOF, "slice_id": canon.slice_id(SLICE_FX)})
envelope("invalid/envelope-key-not-held-in-error", "E_KEY_NOT_HELD is never an error envelope's code.",
         {"error": "E_KEY_NOT_HELD", "outcome": "error"}, 500, "E_ENVELOPE", request=FX_REQUEST)
add("envelope/slice-empty-for-key-not-held", "envelope", "The JSON protocol /slice for a key value with no member "
    "(tenor=10y) is an empty slice, as before (5.6): only the convenience forms answer E_KEY_NOT_HELD.",
    text({"members": [], "outcome": "ok", "slice": SLICE_FX}), status=200, keys=gv.ALL_KEYS,
    request={"asof": ASOF, "slice_id": canon.slice_id(SLICE_FX)}, outcome="ok", results=[])

# ---------------------------------------------------------------------------
# S7: a host of plain files (9.10).

FILES = "files.example.net"
FB = f"https://{FILES}"
FILES_KEYS = {FILES: gv.https_env(FILES, gv.key_entry("files-2020", gv.T0))}
FILES_TEMPLATES = {
    "bindings": f"{FB}/bindings/{{name}}.json", "blob": f"{FB}/blobs/{{sha256}}",
    "catalog": f"{FB}/catalog.json", "descriptor": f"{FB}/descriptors/{{hash}}.json",
    "manifest": f"{FB}/manifests/{{slice_id}}/{{members_hash}}.json", "members": f"{FB}/members/{{name}}.json",
    "receipt": f"{FB}/receipts/{{hash}}.json", "versions": f"{FB}/versions/{{cell_id}}.json",
}
REQUIRED = {k: v for k, v in FILES_TEMPLATES.items() if k in ("bindings", "descriptor", "receipt", "versions")}


def files_doc(files=None, host=FILES, **over):
    doc = {"files": FILES_TEMPLATES if files is None else files, "host": host, "proto": canon.PROTO}
    doc.update(over)
    return {k: v for k, v in doc.items() if v is not None}


def files_env(doc=None, keys=None, files_status=200, key_status=200, host=FILES):
    keydoc = keys if keys is not None else json.loads(gv.https_env(host, gv.key_entry("files-2020", gv.T0))
                                                      ["https"]["body"])
    e = {"keys": {"https": {"status": key_status}}, "files": {"https": {"status": files_status}}}
    if key_status == 200:
        e["keys"]["https"]["body"] = keydoc if isinstance(keydoc, str) else json.dumps(keydoc, indent=2)
    if files_status == 200:
        e["files"]["https"]["body"] = doc if isinstance(doc, str) else json.dumps(
            doc if doc is not None else files_doc(host=host), indent=2)
    return e


def files_vector(id_, why, env, error=None, host=FILES, known=None):
    extra = {} if error else {"files": known if known is not None else FILES_TEMPLATES}
    add(id_, "files", why, error=error, host=host, env=env, **extra)


files_vector("files/document", "A files document at /.well-known/datumesh-files.json naming every member of 9.10, "
             "on the host; it agrees with the key document on host and proto.", files_env())
files_vector("files/required-only", "Only the four required members: receipt, descriptor, bindings and versions.",
             files_env(files_doc(REQUIRED)), known=REQUIRED)
files_vector("files/unknown-members", "Unknown members are ignored, at the top level and in `files`, and are not "
             "checked (as in 9.6): they are dropped from the result.",
             files_env(files_doc(dict(FILES_TEMPLATES, x_search="not a URL {at all"), x_generator="publish 0.6",
                                 updated="2026-12-01")))
LOCAL = "files.local.invalid"
LB = "http://127.0.0.1:8080"
LOCAL_TEMPLATES = {k: v.replace(FB, LB) for k, v in REQUIRED.items()}
files_vector("files/unrooted-loopback", "An unrooted host's files document (supplied out of band, as its key "
             "document is, 2.5) may name loopback URLs, all on one origin (9.6's loopback rule).",
             files_env(files_doc(LOCAL_TEMPLATES, host=LOCAL), host=LOCAL), host=LOCAL, known=LOCAL_TEMPLATES)

for name, env, error, why in [
    ("not-found", files_env(files_status=404), "E_FILES_DOC", "A files host is resolved through its files document: "
     "a 404 there is E_FILES_DOC."),
    ("server-error", files_env(files_status=503), "E_FILES_DOC", "Any status but 200 is E_FILES_DOC."),
    ("not-json", files_env("<html>files</html>"), "E_FILES_DOC", "A files document that is not strict JSON."),
    ("not-object", files_env("[]"), "E_FILES_DOC", "A files document is an object."),
    ("host-mismatch", files_env(files_doc(host="other.example.net")), "E_FILES_DOC",
     "The files document names the host it was fetched from."),
    ("proto", files_env(files_doc(proto="datumesh/2")), "E_FILES_DOC", "proto is datumesh/1."),
    ("key-doc-other-host", files_env(keys={"host": "other.example.net", "keys": [gv.key_entry("files-2020", gv.T0)],
                                           "proto": canon.PROTO}), "E_FILES_DOC",
     "The two documents describe the same host (as 9.6 step 4): a key document naming another host fails here, as "
     "E_FILES_DOC."),
    ("files-not-object", files_env(files_doc(files=[])), "E_FILES_DOC", "`files` is an object."),
    ("no-receipt", files_env(files_doc({k: v for k, v in REQUIRED.items() if k != "receipt"})), "E_FILES_DOC",
     "`receipt` is required."),
    ("no-versions", files_env(files_doc({k: v for k, v in REQUIRED.items() if k != "versions"})), "E_FILES_DOC",
     "`versions` is required."),
    ("no-bindings", files_env(files_doc({k: v for k, v in REQUIRED.items() if k != "bindings"})), "E_FILES_DOC",
     "`bindings` is required."),
    ("other-host-url", files_env(files_doc(dict(FILES_TEMPLATES, receipt="https://cdn.example.com/r/{hash}.json"))),
     "E_FILES_DOC", "Every URL is on this host (9.6's rule): TLS authenticates the host only."),
    ("port", files_env(files_doc(dict(FILES_TEMPLATES, receipt=f"https://{FILES}:443/receipts/{{hash}}.json"))),
     "E_FILES_DOC", "A port, even :443, is not on the host."),
    ("placeholder-twice", files_env(files_doc(dict(FILES_TEMPLATES, versions=f"{FB}/{{cell_id}}/{{cell_id}}.json"))),
     "E_FILES_DOC", "Each placeholder exactly once."),
    ("placeholder-missing", files_env(files_doc(dict(FILES_TEMPLATES, bindings=f"{FB}/bindings.json"))),
     "E_FILES_DOC", "bindings has {name}."),
    ("placeholder-unknown", files_env(files_doc(dict(FILES_TEMPLATES, receipt=f"{FB}/receipts/{{hash}}{{ext}}"))),
     "E_FILES_DOC", "Every brace belongs to a listed placeholder: {ext} is not one."),
    ("catalog-placeholder", files_env(files_doc(dict(FILES_TEMPLATES, catalog=f"{FB}/catalog/{{name}}.json"))),
     "E_FILES_DOC", "catalog has no placeholder."),
    ("http-rooted", files_env(files_doc(dict(FILES_TEMPLATES, receipt=f"http://{FILES}/receipts/{{hash}}.json"))),
     "E_FILES_DOC", "A rooted host is https only."),
    ("loopback-rooted", files_env(files_doc(dict(FILES_TEMPLATES, receipt=f"{LB}/receipts/{{hash}}.json"))),
     "E_FILES_DOC", "Loopback URLs only for an unrooted host."),
    ("unrooted-two-origins", files_env(files_doc(dict(LOCAL_TEMPLATES, receipt="http://localhost:8080/r/{hash}"),
                                                 host=LOCAL), host=LOCAL), "E_FILES_DOC",
     "One origin: 127.0.0.1:8080 and localhost:8080 are two."),
]:
    files_vector(f"invalid/files-{name}", why, env, error, host=LOCAL if "unrooted" in name else FILES)
files_vector("invalid/files-keys-unavailable", "Step 1: the key document first; not retrieved is E_KEY_UNAVAILABLE, "
             "as in 9.3.", files_env(key_status=404), "E_KEY_UNAVAILABLE")
files_vector("invalid/files-key-doc-malformed", "Step 5: a key document that breaks 9.2 is E_KEY_DOC.",
             files_env(keys={"host": FILES, "keys": [], "proto": canon.PROTO}), "E_KEY_DOC")

# A spec-0.7.0 client looks for the mesh document only: a files host answers it 404, and the client fails safe.
FILES_ONLY_KEYS = json.dumps({"host": "mesh.example.org", "keys": [gv.key_entry("calc-2020", gv.T0)],
                              "proto": canon.PROTO}, indent=2)
add("invalid/mesh-files-host-only", "mesh", "A host that serves a key document and a files document but no mesh "
    "document: a client of spec-0.7.0, which looks for the mesh document only, gets 404 there and fails safe with "
    "E_MESH_DOC, never a wrong answer (9.10).", error="E_MESH_DOC", host="mesh.example.org",
    env={"keys": {"https": {"status": 200, "body": FILES_ONLY_KEYS}}, "mesh": {"https": {"status": 404}}})

# --- the stored cells of the files host, their receipts (signed by files-2020), and the index files

FX_FN = f"{FILES}/fx_rate"
FX_HASH = gv.FX_HASH


def fcell(quote):
    return {"args": {"base": S("EUR"), "date": D("2024-03-15"), "quote": S(quote)}, "fn": "fx_rate",
            "fn_hash": FX_HASH, "ns": FILES}


def frec(cell, value, at, asof=None, withdrawn=None):
    summary = f"The EUR/{cell['args']['quote']['value']} reference rate for 15 March 2024, as published at {at[:10]}."
    r = gv.receipt(cell, "number", value or "1", summary, "files-2020", asof=asof or at, tx=at)
    if withdrawn is not None:
        del r["type"], r["value"]
        r["withdrawn"] = withdrawn
    return gv.signed(r, "files-2020")


USD = fcell("USD")
V1 = frec(USD, "1.0892", "2024-03-15T16:00:00.000000Z")
V2 = frec(USD, "1.0895", "2024-03-18T16:00:00.000000Z")
V3 = frec(USD, None, "2024-03-20T16:00:00.000000Z",
          withdrawn="The 15 March 2024 rate was published in error and is withdrawn.")
V_LATE = frec(USD, "1.0897", "2024-03-22T00:00:00.000000Z", asof="2024-03-23T00:00:00.000000Z")
V4 = frec(USD, "1.09", "2024-03-25T16:00:00.000000Z")
USD_VERSIONS = [V1, V2, V3, V_LATE, V4]


def entry(r):
    return {"asof": r["asof"], "receipt": canon.receipt_hash(r), "tx": r["tx"]}


def versions_file(cell, receipts, next_=None):
    doc = {"cell": cell, "versions": sorted((entry(r) for r in receipts), key=lambda e: (e["tx"], e["receipt"]))}
    if next_:
        doc["next"] = next_
    return doc


def page_url(cell, n):
    return f"{FB}/versions/{cell_id(cell)}.{n}.json"


USD_FILE = versions_file(USD, USD_VERSIONS)


def versions_vector(id_, why, doc, error=None, cell=USD, raw=None):
    add(id_, "files-versions", why, raw if raw is not None else text(doc) if not isinstance(doc, str) else doc, error,
        cell_id=cell_id(cell), host=FILES)


versions_vector("files-versions/one-page", "A versions file (9.10): 9.8's answer without from and to: the cell and "
                "every version the files hold, ascending by tx, then receipt hash. A withdrawal is listed as any "
                "version; the reader sees `withdrawn` in its receipt.", USD_FILE)
versions_vector("files-versions/unknown-members", "Unknown members of a versions file and of its entries are ignored.",
                dict(USD_FILE, x_generated="2026-12-01T00:00:00.000000Z",
                     versions=[dict(e, x_size=812) for e in USD_FILE["versions"]]))
versions_vector("files-versions/empty", "A stored cell's versions file with no version yet: an empty array.",
                versions_file(USD, []))
E = USD_FILE["versions"]
for name, doc, why in [
    ("unsorted", dict(USD_FILE, versions=[E[1], E[0]] + E[2:]), "Versions are ascending by tx."),
    ("duplicate", dict(USD_FILE, versions=[E[0], E[0]] + E[1:]), "A version is listed once."),
    ("cell-mismatch", dict(USD_FILE, cell=fcell("GBP")), "The file's cell is the cell requested (its id)."),
    ("cell-unresolved", dict(USD_FILE, cell={k: v for k, v in USD.items() if k != "fn_hash"}),
     "The file's cell is resolved: it has fn_hash (4.4)."),
    ("tx-after-asof", dict(USD_FILE, versions=[dict(E[0], tx="2024-03-16T00:00:00.000000Z")] + E[1:]),
     "An entry keeps tx <= asof (8.2)."),
    ("bad-instant", dict(USD_FILE, versions=[dict(E[0], tx="2024-03-15T16:00:00Z")] + E[1:]),
     "tx is an instant in the form of 3.3."),
    ("no-receipt", dict(USD_FILE, versions=[{k: v for k, v in E[0].items() if k != "receipt"}] + E[1:]),
     "An entry has tx, asof and receipt."),
    ("next-short-page", dict(USD_FILE, next=page_url(USD, 2)),
     "A page with `next` holds exactly 1,000 versions: pages are written in advance and only grow."),
    ("not-json", "{\"cell\": ", "A versions file is strict JSON."),
]:
    versions_vector(f"invalid/files-versions-{name}", why, doc, "E_FILES_DOC")

# A cell with 1,001 versions: two pages.
JPY = fcell("JPY")
JPY_VERSIONS = []
_day0 = _dt.datetime(2020, 1, 2, 16, 0, tzinfo=_dt.timezone.utc)
for i in range(1001):
    at = (_day0 + _dt.timedelta(days=i)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    JPY_VERSIONS.append(frec(JPY, str(150 + i), at))
JPY_PAGE1 = versions_file(JPY, JPY_VERSIONS[:1000], next_=page_url(JPY, 2))
JPY_PAGE2 = versions_file(JPY, JPY_VERSIONS[1000:])
versions_vector("files-versions/page-full-with-next", "A cell with more than 1,000 versions: the first page holds "
                "exactly 1,000 and names the next page in `next`, a URL on the host.", None, cell=JPY,
                raw=compact(JPY_PAGE1))
versions_vector("files-versions/last-page", "The last page holds the rest and has no `next`.", JPY_PAGE2, cell=JPY)
versions_vector("invalid/files-versions-over-1000", "A page holds at most 1,000 versions.", None, "E_FILES_DOC",
                cell=JPY, raw=compact(versions_file(JPY, JPY_VERSIONS)))
versions_vector("invalid/files-versions-next-other-host", "`next` is on the host, as every URL of a files host.",
                None, "E_FILES_DOC", cell=JPY,
                raw=compact(dict(JPY_PAGE1, next=f"https://cdn.example.com/{cell_id(JPY)}.2.json")))


# --- as-of picks: the version the 5.5 ok rule picks, verified with the key document alone

def pick(id_, why, pages, asof, outcome=None, picked=None, receipts=None, error=None, cell=USD, big=False):
    extra = {"cell_id": cell_id(cell), "host": FILES, "keys": FILES_KEYS,
             "pages": [compact(p) if big else text(p) for p in pages], "receipts": receipts or {}}
    if asof is not None:
        extra["asof"] = asof
    if error is None:
        extra.update(outcome=outcome, picked=picked)
    add(id_, "asof-pick", why, error=error, **extra)


def rec(*rs):
    return {canon.receipt_hash(r): text(r) for r in rs}


H = canon.receipt_hash
pick("asof-pick/latest-no-asof", "No asof: the reader takes the latest version in the files (\"as published\"), "
     "here V4, and verifies its receipt by section 10 with the host's key document alone.",
     [USD_FILE], None, "ok", H(V4), rec(V4))
pick("asof-pick/before-first-version", "An asof before the first version's tx: no version is known as of then; the "
     "cell has no value (not_covered, nothing picked).", [USD_FILE], "2024-03-01T00:00:00.000000Z", "not_covered",
     None)
pick("asof-pick/at-first-tx", "An asof equal to a version's tx and asof picks it.", [USD_FILE],
     V1["tx"], "ok", H(V1), rec(V1))
pick("asof-pick/between-versions", "Between two versions: the earlier one, the latest known as of the asof.",
     [USD_FILE], "2024-03-17T00:00:00.000000Z", "ok", H(V1), rec(V1))
pick("asof-pick/after-correction", "After the correction V2: V2.", [USD_FILE], "2024-03-19T09:00:00.000000Z",
     "ok", H(V2), rec(V2))
pick("asof-pick/withdrawn", "The latest version as of the asof is a withdrawal: the reader answers as a mesh does, "
     "not_covered with that withdrawal (picked), which verifies like any stored receipt.", [USD_FILE],
     "2024-03-21T00:00:00.000000Z", "not_covered", H(V3), rec(V3))
pick("asof-pick/asof-later-than-tx-skipped", "A version known (tx at or before the asof) whose own asof is later "
     "than the requested asof states nothing about it yet: the ok rule needs the receipt's asof at or before the "
     "requested one, so the reader takes the version before it, here the withdrawal V3.", [USD_FILE],
     "2024-03-22T12:00:00.000000Z", "not_covered", H(V3), rec(V3))
pick("asof-pick/asof-later-than-tx-reached", "Once the requested asof reaches that version's asof, it is picked.",
     [USD_FILE], "2024-03-24T00:00:00.000000Z", "ok", H(V_LATE), rec(V_LATE))
pick("asof-pick/republished-after-withdrawal", "A new version after a withdrawal gives the cell a value again.",
     [USD_FILE], "2024-04-01T00:00:00.000000Z", "ok", H(V4), rec(V4))
GBP = fcell("GBP")
G1 = frec(GBP, "0.8571", "2024-03-15T16:00:00.000000Z")
G2 = frec(GBP, "0.8572", "2024-03-15T16:00:00.000000Z")
G_LAST = max((G1, G2), key=H)
pick("asof-pick/same-tx-by-receipt-hash", "Two versions with one tx are ordered by receipt hash (9.8): the later in "
     "that order is the latest.", [versions_file(GBP, [G1, G2])], "2024-03-16T00:00:00.000000Z", "ok", H(G_LAST),
     rec(G_LAST), cell=GBP)
pick("asof-pick/two-pages-latest", "A versions file in two pages: the reader follows `next`; with no asof the latest "
     "version is the one on the last page.", [JPY_PAGE1, JPY_PAGE2], None, "ok", H(JPY_VERSIONS[1000]),
     rec(JPY_VERSIONS[1000]), cell=JPY, big=True)
pick("asof-pick/two-pages-first-page", "In two pages, an asof whose version is on the first page.",
     [JPY_PAGE1, JPY_PAGE2], "2020-05-15T00:00:00.000000Z", "ok", H(JPY_VERSIONS[133]), rec(JPY_VERSIONS[133]),
     cell=JPY, big=True)
assert JPY_VERSIONS[133]["tx"] < "2020-05-15T00:00:00.000000Z" < JPY_VERSIONS[134]["tx"]

TAMPERED = dict(V2, value="1.1895")
OTHER_KEY = gv.signed(dict({k: v for k, v in V2.items() if k != "sig"},
                           computed_by=f"{FILES}#{gv.keypair_fields('files-2024')['key_id']}"), "files-2024")
LYING = dict(USD_FILE, versions=[dict(e, asof="2024-03-19T00:00:00.000000Z", tx="2024-03-19T00:00:00.000000Z")
                                 if e["receipt"] == H(V2) else e for e in USD_FILE["versions"]])
for name, pages, asof, receipts, error, why, cell in [
    ("receipt-missing", [USD_FILE], "2024-03-19T09:00:00.000000Z", {}, "E_FILES_DOC",
     "The versions file names a receipt the host does not serve.", USD),
    ("receipt-other-hash", [USD_FILE], "2024-03-19T09:00:00.000000Z", {H(V2): text(V1)}, "E_FILES_DOC",
     "The receipt served under the entry's hash has another hash.", USD),
    ("receipt-tampered", [USD_FILE], "2024-03-19T09:00:00.000000Z", {H(V2): text(TAMPERED)}, "E_SIGNATURE",
     "A tampered receipt on the host is refused by section 10: the files add no trust of their own.", USD),
    ("receipt-unknown-key", [versions_file(USD, [V1, OTHER_KEY])], "2024-03-19T09:00:00.000000Z",
     rec(OTHER_KEY), "E_KEY_UNKNOWN", "A receipt signed by a key the host's key document does not hold.", USD),
    ("entry-disagrees", [LYING], "2024-03-19T09:00:00.000000Z", rec(V2), "E_FILES_DOC",
     "The entry's tx and asof are the receipt's: an index that disagrees with the receipt it lists is refused.", USD),
    ("receipt-other-cell", [dict(versions_file(GBP, [G1]), versions=[entry(V1)])], "2024-03-16T00:00:00.000000Z",
     rec(V1), "E_FILES_DOC", "The receipt is of the file's cell.", GBP),
    ("pages-out-of-order", [JPY_PAGE2, JPY_PAGE1], None, rec(JPY_VERSIONS[999]), "E_FILES_DOC",
     "Pages follow each other: every page but the last has `next`.", JPY),
    ("last-page-has-next", [JPY_PAGE1], None, rec(JPY_VERSIONS[999]), "E_FILES_DOC",
     "The reader follows `next` to the end: a set of pages whose last names a next page is not the whole file.", JPY),
]:
    pick(f"invalid/asof-pick-{name}", why, pages, asof, receipts=receipts, error=error, cell=cell,
         big=cell is JPY)

# --- the bindings file

OLD_HASH = hashlib.sha256(b"spec-0.7.1 vector: an earlier descriptor of files.example.net/fx_rate").hexdigest()
CLASS_HASH = hashlib.sha256(b"spec-0.7.1 vector: the class files.example.net/currency_pair").hexdigest()
HISTORY = {"bindings": [{"fn_hash": OLD_HASH, "since": "2023-01-01T00:00:00.000000Z",
                         "until": "2023-06-01T00:00:00.000000Z"},
                        {"fn_hash": FX_HASH, "since": "2024-01-01T00:00:00.000000Z"}], "name": FX_FN}


def bindings(id_, why, doc, name=FX_FN, asof=None, binding=None, error=None, raw=None):
    extra = {"name": name}
    if asof is not None:
        extra["asof"] = asof
        if error is None:
            extra["binding"] = binding
    add(id_, "files-bindings", why, raw if raw is not None else text(doc), error, **extra)


B_OLD, B_FX = HISTORY["bindings"]
bindings("files-bindings/history", "A bindings file holds the whole history of one name, ascending by since; "
         "`until` comes from a close (9.7). Without an asof only the file is checked.", HISTORY)
bindings("files-bindings/open-now", "The binding open at the asof, by the rule of a mesh's bindings answer.",
         HISTORY, asof="2024-02-01T00:00:00.000000Z", binding=B_FX)
bindings("files-bindings/before-first", "Before the first binding the name is unbound: no binding.", HISTORY,
         asof="2022-06-01T00:00:00.000000Z", binding=None)
bindings("files-bindings/before-close", "Before its close the earlier binding is open.", HISTORY,
         asof="2023-03-01T00:00:00.000000Z", binding=B_OLD)
bindings("files-bindings/after-close", "From its `until` on, a closed binding is not open: the name is unbound until "
         "it is bound again.", HISTORY, asof="2023-06-01T00:00:00.000000Z", binding=None)
REBOUND = {"bindings": [{"fn_hash": OLD_HASH, "since": "2023-01-01T00:00:00.000000Z"},
                        {"fn_hash": FX_HASH, "since": "2024-01-01T00:00:00.000000Z"}], "name": FX_FN}
bindings("files-bindings/rebound", "A rebinding without a close: the earlier binding is open until the next one's "
         "since.", REBOUND, asof="2023-12-31T00:00:00.000000Z", binding=REBOUND["bindings"][0])
bindings("files-bindings/class", "A class name is bound with class_hash in place of fn_hash (16.1).",
         {"bindings": [{"class_hash": CLASS_HASH, "since": "2024-01-01T00:00:00.000000Z"}],
          "name": f"{FILES}/currency_pair"}, name=f"{FILES}/currency_pair", asof="2024-06-01T00:00:00.000000Z",
         binding={"class_hash": CLASS_HASH, "since": "2024-01-01T00:00:00.000000Z"})
bindings("files-bindings/unknown-members", "Unknown members are ignored, and the binding a reader takes has the known "
         "members only.", dict(HISTORY, x_note="kept by publish --to-folder",
                               bindings=[B_OLD, dict(B_FX, x_by="publisher")]),
         asof="2024-02-01T00:00:00.000000Z", binding=B_FX)
for name, doc, fn, why in [
    ("unsorted", dict(HISTORY, bindings=[B_FX, B_OLD]), FX_FN, "Bindings are ascending by since."),
    ("both-hashes", dict(HISTORY, bindings=[dict(B_FX, class_hash=CLASS_HASH)]), FX_FN,
     "A binding has fn_hash or class_hash, not both."),
    ("no-hash", dict(HISTORY, bindings=[{"since": B_FX["since"]}]), FX_FN, "A binding has fn_hash or class_hash."),
    ("until-before-since", dict(HISTORY, bindings=[dict(B_OLD, until="2022-06-01T00:00:00.000000Z")]), FX_FN,
     "until is later than since."),
    ("overlap", dict(HISTORY, bindings=[dict(B_OLD, until="2024-06-01T00:00:00.000000Z"), B_FX]), FX_FN,
     "A binding starts at or after the close of the one before."),
    ("name-mismatch", HISTORY, f"{FILES}/fx_mid", "The file names the name requested."),
    ("bad-hash", dict(HISTORY, bindings=[dict(B_FX, fn_hash=FX_HASH.upper())]), FX_FN,
     "fn_hash is 64 lowercase hex digits."),
    ("bad-instant", dict(HISTORY, bindings=[dict(B_FX, since="2024-01-01")]), FX_FN, "since is an instant (3.3)."),
]:
    bindings(f"invalid/files-bindings-{name}", why, doc, name=fn, error="E_FILES_DOC")

# --- the members file, in place of a slice

MEMBER_CELLS = sorted([USD, GBP, JPY], key=cell_id)
MEMBERS = {"fn_hash": FX_HASH, "members": [{"args": c["args"], "cell_id": cell_id(c)} for c in MEMBER_CELLS],
           "name": FX_FN}


def members(id_, why, doc, error=None, name=FX_FN):
    add(id_, "files-members", why, text(doc), error, host=FILES, name=name)


members("files-members/page", "A members file (9.10), in place of slices: every stored cell of the function the files "
        "hold, as of the last write, in publication order. The reader filters by a slice's fixed arguments itself and "
        "reads each member's versions file.", MEMBERS)
members("files-members/unknown-members", "Unknown members are ignored.",
        dict(MEMBERS, x_count=3, members=[dict(m, x_first_tx="2024-03-15T16:00:00.000000Z")
                                          for m in MEMBERS["members"]]))
M = MEMBERS["members"]
members("files-members/publication-order", "Members are in the order the host first published them, not sorted: "
        "a later write appended the first cell (9.10, D130).", dict(MEMBERS, members=[M[1], M[2], M[0]]))
for name, doc, why in [
    ("duplicate", dict(MEMBERS, members=[M[0], M[1], M[0]]), "A cell appears once among the members."),
    ("cell-id-mismatch", dict(MEMBERS, members=[dict(M[0], cell_id=M[1]["cell_id"])] + M[1:]),
     "cell_id is the id of the cell the name, fn_hash and args make (4.4)."),
    ("slice-marker", dict(MEMBERS, members=[dict(M[0], args=dict(M[0]["args"], date="*"))] + M[1:]),
     "A member's arguments are all bound."),
    ("args-not-typed", dict(MEMBERS, members=[dict(M[0], args={"base": "EUR"})] + M[1:]),
     "Arguments are typed scalars (4.1)."),
    ("bad-fn-hash", dict(MEMBERS, fn_hash="0" * 63), "fn_hash is 64 lowercase hex digits."),
    ("next-short-page", dict(MEMBERS, next=f"{FB}/members/{FX_FN}.2.json"), "A page with `next` holds exactly 1,000."),
]:
    members(f"invalid/files-members-{name}", why, doc, "E_FILES_DOC")
members("invalid/files-members-name-mismatch", "The file names the function requested.", MEMBERS, "E_FILES_DOC",
        name=f"{FILES}/fx_mid")

# --- the publisher's catalogue

CATALOG = {"entries": [
    {"cells": 0, "description": "A currency pair: a base and a quote currency.", "kind": "class",
     "label": "currency pair", "name": f"{FILES}/currency_pair", "publisher": FILES},
    {"cells": 3, "description": "The reference rate: units of quote per unit of base.",
     "facets": {"domain": ["finance"], "measure": ["exchange_rate"], "thing": ["currency"]}, "kind": "function",
     "label": "reference exchange rate", "name": FX_FN, "publisher": FILES}],
    "generated": "2026-12-01T09:00:00.000000Z", "host": FILES, "proto": canon.PROTO}


def catalog(id_, why, doc, error=None, raw=None):
    add(id_, "catalog", why, raw if raw is not None else text(doc), error, host=FILES)


catalog("catalog/files-host", "The publisher's catalogue (9.10): the functions under the host, each in the form of "
        "a catalogue entry (name, kind, label, description, publisher, facets when given) with `cells`, the count "
        "of stored cells; unsigned, like the mesh document. A listing reads it.", CATALOG)
catalog("catalog/minimal", "label, description and facets are optional; an empty catalogue is valid too.",
        dict(CATALOG, entries=[{"cells": 3, "kind": "function", "name": FX_FN, "publisher": FILES}]))
catalog("catalog/empty", "A catalogue with no entries.", dict(CATALOG, entries=[]))
catalog("catalog/unknown-members", "Unknown members are ignored, at the top level and in entries.",
        dict(CATALOG, x_build="7", entries=[dict(e, score="1", x_rank=2) for e in CATALOG["entries"]]))
C0, C1 = CATALOG["entries"]
for name, doc, why in [
    ("host-mismatch", dict(CATALOG, host="other.example.net"), "The catalogue names the host it was fetched from."),
    ("proto", dict(CATALOG, proto="datumesh/2"), "proto is datumesh/1."),
    ("other-host-entry", dict(CATALOG, entries=[C0, dict(C1, name="rates.example.org/fx_rate")]),
     "The entries cover only the functions under the catalogue's host."),
    ("publisher-mismatch", dict(CATALOG, entries=[C0, dict(C1, publisher="rates.example.org")]),
     "An entry's publisher is the host of its name (D108)."),
    ("unsorted", dict(CATALOG, entries=[C1, C0]), "Entries are ascending by name."),
    ("duplicate", dict(CATALOG, entries=[C0, C0, C1]), "A name appears once."),
    ("kind", dict(CATALOG, entries=[C0, dict(C1, kind="object")]), "kind is function or class."),
    ("no-cells", dict(CATALOG, entries=[C0, {k: v for k, v in C1.items() if k != "cells"}]), "cells is required."),
    ("facets-unknown-key", dict(CATALOG, entries=[C0, dict(C1, facets={"colour": ["red"]})]),
     "facets follow 16.8: the five keys only."),
    ("description-empty", dict(CATALOG, entries=[C0, dict(C1, description="")]), "A description is 1 to 1024 bytes."),
    ("generated", dict(CATALOG, generated="2026-12-01"), "generated is an instant."),
]:
    catalog(f"invalid/catalog-{name}", why, doc, "E_FILES_DOC")
catalog("invalid/catalog-cells-fraction", "cells is an integer written as 5.5 writes integers: 3.0 is not one.",
        None, "E_FILES_DOC", raw=text(CATALOG).replace('"cells": 3', '"cells": 3.0'))


def main():
    ids = [v["id"] for v in VECTORS]
    assert len(ids) == len(set(ids)), "duplicate ids"
    for vec in VECTORS:
        path = OUT / f"{vec['id']}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(vec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    valid = sum(v["valid"] for v in VECTORS)
    print(f"wrote {len(VECTORS)} vectors ({valid} valid, {len(VECTORS) - valid} invalid)")


if __name__ == "__main__":
    main()
