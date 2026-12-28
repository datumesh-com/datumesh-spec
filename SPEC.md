# Datumesh protocol, version 1

Status: draft, revision `spec-0.7.3`. Identifier in data: `datumesh/1`. Changes are listed in section 14.

Datumesh is an open protocol for addressable, verifiable data cells: a name, a resolver, a signed answer, and a lineage you can follow. This document defines how a cell is named (the cell URI), how it is written as canonical bytes, what a signed answer (a receipt) contains, what a mesh returns around it (the response envelope), how keys are published, and how a verifier checks a receipt, including receipts whose lineage cites whole slices of cells. Section 15 defines the formula dialect, the default language of computed functions. The units a function may declare are listed in `units.md`, which is part of this specification. Storage formats, wire protocols, resolvers and the engine are out of scope.

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119 and RFC 8174.

Everything hashed or signed under these rules is hashed or signed forever. The rules are therefore strict: **where an input could be read two ways, it is rejected, not normalised.** A verifier never guesses.

The executable form of this document is `tools/canon.py`, with `tools/formula.py` and `tools/fdecimal.py` for section 15; the vectors under `vectors/` are normative examples. If the prose and the vectors disagree, that is a bug in this document to be reported, not a choice for implementers.

## Contents

1. Terms
2. Names
3. Scalar types and lexical forms
4. JSON forms: typed scalars, arguments, references, cells, limits
5. Cell URIs and response envelopes
6. Canonical encoding and hashing
7. Function descriptors, function identity and units
8. Receipts
9. Keys
10. Verification
11. Test vectors
12. Security considerations
13. Decisions and rationale
14. Changes
15. The formula dialect
16. Classes
- Appendix A: collected ABNF

## 1. Terms

- **Namespace**: a DNS name the publisher controls, optionally followed by path segments: `rates.example.org`, `example.org/central_bank/stats`.
- **Function**: a name within a namespace, together with a descriptor (section 7) that fixes its signature and code. Its fully qualified name is `<namespace>/<function>`, Go-module style, e.g. `ecb.europa.eu/fx_rate`.
- **Function hash**: SHA-256 of the canonical descriptor. A name resolves to a current function hash; cells and receipts pin the hash.
- **Cell**: a function applied to a complete tuple of typed scalar arguments. A cell has at most one value at any transaction time.
- **Slice**: a function applied to a tuple in which one or more arguments are left open, or bounded by a range. A slice denotes a set of cells. It can be named and canonicalised but never has a receipt. A computed receipt can cite a slice it read as one input entry (15.13).
- **Slice entry**: the `inputs` entry `slice:<slice id>:<members hash>` for a slice read (8.1, 15.13). Its **manifest** lists the members' receipt hashes.
- **Valid time**: the time a value is about (a rate *for* 15 March). It is carried by ordinary arguments that the function declares as valid-time arguments.
- **Transaction time**: the time the system knew a value. Every call has an `asof` transaction time (default: now). Every receipt carries `asof` (as of when it answers), `tx` (when the value it gives was recorded) and `issued` (when it was signed).
- **Receipt**: a signed statement of one cell's value as of one transaction time, with its lineage.
- **Mesh**: any HTTPS host that resolves cells and serves receipts.
- **Unrooted namespace**: a namespace whose host is under `.invalid`, which never resolves (2.5). Every other namespace is rooted.
- **Unit**: what a number means, such as `EUR` or `degC`. A function declares the unit of every number argument and number return (7.1). Values and receipts never carry units.
- **Blob**: a scalar whose value names content by its hash, byte length and media type (3.7). The content itself travels out of band.
- **Envelope**: the JSON body a mesh returns around a receipt (5.5). It is the mesh's statement, unsigned; the receipt inside is the signer's.
- **Formula**: the default language of computed functions, `code.lang = "formula"` (section 15).
- **Alias**: a short local name such as `ecb/fx_rate`. Aliases are a resolver convenience. They never appear in anything hashed, signed, or written as a cell URI.

## 2. Names

### 2.1 DNS names

A DNS name is written in lowercase ASCII:

- two or more labels separated by `.`; no trailing dot;
- each label is 1-63 characters from `a-z`, `0-9` and `-`, not starting or ending with `-`;
- at most 253 characters in total;
- the last label is not all digits, so IPv4 addresses are excluded.

Internationalised domain names appear only as A-labels (`xn--bcher-kva.example`). Uppercase letters and U-labels are rejected with `E_CANON_NAME`, not folded. The A-label's Punycode is not validated further; it is treated as an opaque LDH string, as DNS treats it.

### 2.2 Names of functions, path segments, arguments and code languages

A name is lowercase snake_case:

```
name = lower *( lower / DIGIT ) *( "_" 1*( lower / DIGIT ) )
```

So `fx_rate`, `base`, `a01` and `v2_final` are names. `FxRate`, `_x`, `x_`, `a__b` and `1st` are not. A name is at most 64 characters (`E_CANON_LIMIT`).

### 2.3 Namespaces and fully qualified function names

```
namespace     = dns-name *( "/" segment )
segment       = name / dns-name                ; since spec-0.6.1: a segment after the host may be a DNS name
function-name = namespace "/" name              ; at most 512 characters
```

The last segment of a fully qualified function name is the function. Everything before it is the namespace. In `example.org/central_bank/stats/fx_rate`, the namespace is `example.org/central_bank/stats` and the function is `fx_rate`. The DNS name at the start of a namespace is its **host**. The host publishes the keys for every namespace under it (section 9).

**DNS names in later segments** (since `spec-0.6.1`, D106). A segment after the host is a `name` (2.2) or a DNS name (2.1). `datumesh.com/relay/ecb.europa.eu/fx_reference` is a function name: the host is `datumesh.com`, the namespace is `datumesh.com/relay/ecb.europa.eu` and the function is `fx_reference`. A DNS name in a later segment follows 2.1 exactly: lowercase LDH labels of 1-63 characters with no leading or trailing `-`, two or more of them, no trailing dot, at most 253 characters, the last label not all digits, A-labels opaque. So `bank-x.example`, `xn--bcher-kva.example` and `bankofengland.co.uk` are valid segments and `ECB.europa.eu`, `ecb.europa.eu.`, `ecb_x.europa.eu`, `ecb..eu`, `-ecb.europa.eu`, `ecb.europa.eu-` and `10.0.0.1` are not.

- **A segment that is neither a name nor a DNS name is `E_CANON_NAME`.** So is a DNS segment with an uppercase letter, a trailing dot, an underscore, an empty label, a label that begins or ends with `-`, a label of more than 63 characters, more than 253 characters in all or an all-digit last label, and a segment with a `-` and no dot (`bank-x`), which is not a DNS name and not a name. A `name` segment keeps its 64 characters (`E_CANON_LIMIT`, 4.5); **the 64 applies to `name` segments only**. A DNS segment takes 2.1's 253, and the whole function name keeps its 512 (`E_CANON_LIMIT`).
- **These stay a `name`, and a DNS name there is `E_CANON_NAME`:** the last segment of a function name (the function), the last segment of a class name (16), and a method name (2.2).
- **A DNS name in a later segment is a label only.** It gives that domain no authority and proves nothing about it. **The host alone, the first segment, decides:** who publishes the keys for the namespace (9), whether it is rooted or unrooted (2.5: `example.org/x/foo.invalid/f` is rooted, and `local.invalid/x/foo.example/f` is unrooted), and who is the publisher of a cell (5.5: the signer equals the host of `cell.ns`; `publisher` in describe, 16.8). A verifier never fetches anything for a later DNS segment, and a client never reads one as a publisher, a signer or a source: a source is stated in a receipt's `source` (8.1) and nowhere else.
- **Compatibility.** Every name valid before is valid now, with the same meaning: a name segment is a name still, and every existing receipt, descriptor and vector verifies unchanged and keeps its hash. A dotted later segment was `E_CANON_NAME` in `spec-0.6.0`. Libraries before their `spec-0.6.1` releases refuse it (section 14).

Cell URIs (5.1), cells (4.4), receipts (`cell.ns`, `publisher`, 8.1), descriptors' `inputs` (7), key documents' `declarations` (9.2) and a class's `steward.namespace` (16.1) all follow this section; the vectors with a DNS segment, in every one of those places, are `*/dns-segment-*` (11).

### 2.4 Argument names

Argument names are names (2.2). `asof`, `fn_hash` (since `spec-0.4.2`: the cell URI's pin, 5.1), and every name starting with `dm_`, are reserved for the protocol and rejected as argument names (`E_CANON_ARG_NAME`). A function declaring an argument `fn_hash` was valid before `spec-0.4.2` and is not from it on: its descriptor, and the cells and receipts of it, fail with `E_CANON_ARG_NAME`. No vector and no published function the reference knows has one; a publisher that has one republishes the function with the argument renamed.

### 2.5 Unrooted namespaces

Since `spec-0.4.3`. A namespace whose host's last label is `invalid` (`local.invalid`, `agent-7.local.invalid`, `local.invalid/notes`) is **unrooted**. `.invalid` is reserved by RFC 2606, and by RFC 6761 section 6.4 it never resolves, so an unrooted host can never be a real host and no Web PKI certificate names it. Every other namespace is **rooted**.

No grammar changes: `local.invalid` is a DNS name by 2.1 (two labels of letters, the last not all digits), so it is a namespace by 2.3 and a key reference `local.invalid#<key id>` is valid by 9.1 (`cell/unrooted-namespace`).

Being unrooted is a property of a valid namespace; a host is one, and so is a full function name read as a namespace followed by a name, its host deciding, and only its host (since `spec-0.6.1`, 2.3: a later segment is a label, so `rates.example.org/x/foo.invalid/f` is rooted and `local.invalid/x/foo.example/f` is unrooted; `define/dns-segment-invalid-segment-rooted-reads-rooted`, `invalid/define-dns-segment-invalid-segment-reads-unrooted`). A test for it presumes a name valid by 2.1 and 2.3, and an implementation checks the name first (`E_CANON_NAME`): `invalid` alone (one label) and `LOCAL.INVALID` (uppercase) are not names, so they are neither rooted nor unrooted (since `spec-0.5.0`, stated).

- **Rooted functions may not read unrooted ones.** A mesh, or a resolver, refuses at define time a function under a rooted namespace whose `inputs` (7) name a function under an unrooted one. The refusal is define's, like the define-time refusals of 15.12: since `spec-0.5.0` its code is `E_UNROOTED_INPUT` (10.2, at the first such input in `inputs` order, after the name and the descriptor are checked; the `define` vectors, 11), it is not a verification code, and a verifier does not check it. A function under an unrooted namespace may read both.
- **Their receipts are ordinary receipts**, in the one format of section 8, signed with a key of the unrooted host (`computed_by` `local.invalid#<key id>`). They verify only where the signer's key document is reachable: on the machine that holds the key, or where that key document was supplied out of band (9.4; `receipt/unrooted-key-supplied`). Anywhere else there are no keys, and verification stops at step 5 with `E_KEY_UNAVAILABLE` (9.3; `invalid/receipt-unrooted-no-key-document`); a client need not attempt the request. The loopback URLs an unrooted host may use (9.6, since `spec-0.5.0`) are for its mesh document's URLs, `poll` and `next`, never the key document: an unrooted host's key document is not fetched over loopback `http://`, and stays supplied out of band.
- Sharing is by rooting: publishing the functions under a rooted namespace and signing new receipts there, which are new statements with new hashes.

## 3. Scalar types and lexical forms

There are exactly nine types (six before `spec-0.7.3`, which adds `integer`, `year` and `month`). A value has one lexical form per type. Any other spelling is rejected with the code shown.

| Type | JSON | Lexical form | Example | Error |
|---|---|---|---|---|
| `number` | string | `-?(0\|[1-9][0-9]*)(\.[0-9]*[1-9])?`, not `-0` | `"1.0892"` | `E_CANON_NUMBER` |
| `string` | string | NFC, Unicode 15.1 assigned, no controls | `"Zürich"` | `E_CANON_STRING` |
| `boolean` | `true` / `false` | — | `true` | `E_CANON_TYPE` |
| `date` | string | `YYYY-MM-DD` | `"2024-03-15"` | `E_CANON_DATE` |
| `instant` | string | `YYYY-MM-DDTHH:MM:SS.ffffffZ` | `"2024-03-15T16:00:00.000000Z"` | `E_CANON_INSTANT` |
| `blob` | string | `<sha256>:<length>:<media type>` | `"9dc3…330a:17:text/plain"` | `E_CANON_BLOB` |
| `integer` | string | `-?(0\|[1-9][0-9]*)`, not `-0` | `"42"` | `E_CANON_INTEGER` |
| `year` | string | `YYYY` | `"2024"` | `E_CANON_YEAR` |
| `month` | string | `YYYY-MM` | `"2024-03"` | `E_CANON_MONTH` |

A typed scalar's `value` must be a JSON string or boolean (`E_SCHEMA` otherwise: a JSON number, null, array or object). A string for a `boolean`, or a boolean for any other type, is `E_CANON_TYPE`, e.g. the string `"true"` for a boolean. A type name outside the nine also fails with `E_CANON_TYPE`; a client before `spec-0.7.3` knows six, and so refuses a value or declaration of `integer`, `year` or `month` with `E_CANON_TYPE` and fails safe.

### 3.1 Numbers

A number is an exact decimal, written as a JSON string:

```
number = [ "-" ] ( "0" / nonzero *DIGIT ) [ "." *DIGIT nonzero ]
nonzero = %x31-39
```

- ASCII digits only. No `+`, no exponent, no leading zeros, no leading or trailing `.`, no trailing fractional zeros, no whitespace.
- Zero is `0`. `-0` is rejected.
- At most 128 characters, sign and point included (`E_CANON_LIMIT`).
- NaN and infinities have no form.

Two numbers are equal exactly when their lexical forms are equal. A number value carries no precision and no unit: `1.5` and `1.50` are the same value, and only `1.5` is accepted. A publisher who means "1.50 with two significant decimals" says so in the function's documentation or returns a string. The unit of a number is declared once, by the function (7.1).

*Rationale.* JSON numbers are IEEE 754 doubles in every JCS implementation. They cannot hold `0.1` exactly, they lose integers above 2^53, and their canonical text form (ECMAScript `Number.toString`) is a subtle algorithm that implementations get wrong. Decimal strings with one spelling avoid all three problems. Rejecting `1.50`, rather than stripping it to `1.5`, keeps a verifier from having to decide whether the trailing zero meant something. The 128-character limit covers every physical constant and financial quantity written out in full, which also covers the cases an exponent would otherwise be needed for.

### 3.2 Dates

`YYYY-MM-DD` in the proleptic Gregorian calendar, years `0001` to `9999`, a real calendar day (`2023-02-29` is rejected). Two-digit month and day are mandatory.

### 3.3 Instants

`YYYY-MM-DDTHH:MM:SS.ffffffZ`. That is UTC, with uppercase `T` and `Z`, exactly six fractional digits, hours `00`-`23`, minutes and seconds `00`-`59`, and a date as in 3.2.

- **No offsets.** `+01:00` and `-00:00` are rejected; only `Z` appears anywhere in hashed data.
- **Leap seconds are rejected.** `23:59:60` fails with `E_CANON_INSTANT`.
- **Microsecond precision, always written.** `.000000` is mandatory.
- Any failure, an impossible calendar date included, is `E_CANON_INSTANT`.

*Rationale.* Microseconds are the precision of PostgreSQL `timestamptz`, Python `datetime` and most databases a publisher will record `tx` in, so a stored transaction time maps to an instant exactly, with no rounding. Milliseconds would round those values. Nanoseconds would claim a precision few systems have and would overflow 64-bit integer timestamps in year 2262. Fixed width means instants compare correctly as strings, which the verification procedure relies on. Leap seconds are rejected because POSIX time cannot represent them, systems that smear them disagree about what `23:59:60` is, and UTC will stop inserting them by 2035.

### 3.4 Time zones

When a function needs a time zone, it declares an ordinary `string` argument and takes an IANA time zone name (`"Europe/Amsterdam"`). Offsets and local times never appear in hashed data. Datumesh does not validate zone names, because the IANA database changes.

### 3.5 Strings

A string value is checked in this order:

1. **Characters.** Every code point is assigned in Unicode 15.1 (General_Category is not `Cn`). It is not a surrogate. It is not a control character (U+0000-U+001F, U+007F-U+009F). Failure: `E_CANON_STRING`.
2. **Normalisation.** The string is in Normalization Form C, decided with Unicode 15.1 normalisation data or later. A non-NFC string is rejected, not normalised. Failure: `E_CANON_STRING`. An implementation whose platform has older normalisation data must bring its own, because older data can accept strings that are not NFC under 15.1.
3. **Length.** At most 1024 bytes when encoded as UTF-8. Failure: `E_CANON_LIMIT`.

The empty string is a valid value. Format characters (ZWJ, bidi controls) and private-use characters are allowed.

*Rationale.* NFC means visually identical text has one encoding. A string that is NFC under one Unicode version can stop being NFC under a later one, if it contains code points that were unassigned before. Pinning the set of allowed code points to Unicode 15.1 makes validity permanent: by Unicode's normalisation stability policy, every later Unicode version gives the same NFC answer for such strings. `tools/unicode-15.1-assigned.txt` lists the assigned ranges. Control characters are rejected because they render ambiguously and some systems strip them.

### 3.6 Null

There is no null value. `null` is rejected wherever a value is expected (`E_SCHEMA`). An absent value is expressed by a cell having no receipt, or by a cell whose latest version is a withdrawal, **the null version** (8.1, since `spec-0.7.0`), never by a receipt for "nothing".

### 3.7 Blobs

A blob names a sequence of bytes, its **content**, without containing it:

```
blob            = sha256 ":" length ":" media-type
sha256          = 64HEXLOW                         ; SHA-256 of the content
length          = "0" / %x31-39 *DIGIT             ; bytes of content, at most 9007199254740991
media-type      = restricted-name "/" restricted-name   ; at most 128 characters
restricted-name = ( lower / DIGIT ) *( lower / DIGIT / "!" / "#" / "$" / "&" / "-" / "^" / "_" / "." / "+" )
```

- The hash is lowercase hex. The length is a canonical non-negative integer, at most 2^53 - 1.
- The media type is an RFC 6838 `type/subtype`, lowercase, with no parameters and no whitespace. `text/csv;charset=utf-8` and `text/CSV` are rejected. Content of a `text/*` blob SHOULD be UTF-8.
- Every failure is `E_CANON_BLOB`, including a media type longer than 128 characters.
- The 128-character limit applies to the media type as a whole, not to each name: either name may be up to 126 characters, so `a/` followed by 126 characters is accepted and `a/` followed by 127 is not. RFC 6838 limits each name to 127 characters; a media type within 128 always satisfies that, so no separate per-name limit applies.

Only the blob string is hashed and signed. The content is retrieved out of band, by its hash; how is outside this revision. Content that does not hash to `sha256`, or does not have exactly `length` bytes, is not the blob's content (`E_BLOB_MISMATCH`, 10.1 step 7.7). A blob has no unit and cannot be a valid-time argument (section 7). The string type and its 1024-byte limit are unchanged: text longer than that is published as a blob.

*Rationale.* A blob is a scalar whose value is a content hash, so the type system stays "scalars only" and a receipt stays small whatever the content's size. The length lets a client refuse or bound a download before hashing it. The media type tells a client how to read the content. It is not checked against the content, because no verifier can do that reliably.

### 3.8 Integers

Since `spec-0.7.3` (D137). An integer is a whole number with no unit, written as a JSON string:

```
integer = [ "-" ] ( "0" / nonzero *DIGIT )
```

- It is a number's form (3.1) without a fraction: ASCII digits only, no `+`, no exponent, no leading zeros, no point. `-0` is rejected. Every failure is `E_CANON_INTEGER` (`007`, `-0`, `1.0`, `+1`, `1e3`, `1.5`, the empty string).
- At most 128 characters, sign included (`E_CANON_LIMIT`), checked after the form.
- Integers are ordered numerically.
- **An integer has no unit**: a declaration of type `integer` with `unit` is `E_CANON_UNIT` (7). It is for counting numbers, such as a population or a number of employees, that need no unit to be read. A quantity with a unit stays a `number`, money in minor units included (cents are a `number` with a currency). In formulas an integer is a number in `1` (15.8).

### 3.9 Years and months

Since `spec-0.7.3` (D138, D139). A **year** is a year of the proleptic Gregorian calendar of 3.2, and a **month** a month of it, written as JSON strings:

```
year  = 4DIGIT                    ; 0001 to 9999
month = year "-" 2DIGIT           ; month 01 to 12
```

- A year is exactly four digits, `0001` to `9999` (`0999`, not `999`): `24`, `02024`, `+2024`, `0000`, `2024-01` and `2024.0` are `E_CANON_YEAR`.
- A month is a year, `-`, and two digits `01` to `12`: `2024-3`, `2024-13`, `2024-00`, `0000-01`, `2024-03-01` and `202403` are `E_CANON_MONTH`. It is the period form of an index unit (units.md 2.4) and the first seven characters of a date.
- Both are fixed width, so their order as strings is chronological.
- Neither has a unit (`E_CANON_UNIT` on a declaration). Either may be a valid-time argument, with the `asof` default (7).
- **A year or month is a period, not a date and not a number.** There is no implicit conversion: `year_of`, `month_of`, `year_start`, `year_end`, `month_start` and `month_end` cross between them (15.7). A calendar year is not a number in `a`, which is a length of time (units.md 2.6). Other periods (quarters, financial years such as FY2024/25, which spans two calendar years, and VAT periods) are not types; they wait for the period reference class (`spec-0.8`).

*Rationale.* A counting number published as a `number` needed a unit hunted for, and a calendar year published as a `number` needed one too (in the publishing trial of 3 Dec, 68 errors asked for the unit of a year argument, and the year ended as a `string` in 38 of 60 runs, where it sorts and compares as text and cannot be a valid-time argument of a date's kind). A year and a month have one label each, the same everywhere, so they are scalars; every other period has labels that vary by publisher and belongs to a class.

## 4. JSON forms

### 4.1 Typed scalar

```json
{"type": "number", "value": "1.0892"}
```

A JSON object with exactly the members `type` and `value`. `value` is a JSON string, except for booleans, where it is `true` or `false`.

### 4.2 Argument map

A JSON object from argument names to typed scalars. A typed scalar may be replaced by the **slice marker**, the JSON string `"*"`, meaning the argument is open. In a slice object only (4.4), it may also be replaced by a **range object** `{"hi": <lexical>, "lo": <lexical>, "type": <date, instant, number, string, or since `spec-0.7.3` integer, year or month>}`: the argument bounded, both ends inclusive. The order of members is irrelevant on input, and JCS fixes it for hashing. Duplicate names are duplicate JSON members (`E_PARSE_DUPLICATE_KEY`).

### 4.3 Cell reference

What a cell URI denotes, before the function name has been resolved to a hash:

```json
{"args": {...}, "asof": "2024-03-16T09:00:00.000000Z", "fn": "fx_rate", "ns": "rates.example.org"}
```

`asof` is optional (absent: now). Slice markers are allowed. Since `spec-0.4.2` a reference may also carry `fn_hash`, 64 lowercase hex digits (`E_CANON_HEX`), when it is **pinned** to a function: it then denotes the cell of that function, whatever the name is bound to (5.1, 5.8).

### 4.4 Cell

A cell reference with `asof` removed and `fn_hash` added after resolution:

```json
{
  "args": {
    "base":  {"type": "string", "value": "EUR"},
    "date":  {"type": "date",   "value": "2024-03-15"},
    "quote": {"type": "string", "value": "USD"}
  },
  "fn": "fx_rate",
  "fn_hash": "<64 lowercase hex digits>",
  "ns": "rates.example.org"
}
```

The **cell id** is SHA-256 of the cell's canonical bytes. A cell object may contain slice markers; it then denotes a slice, and its id may be used as a cache key. A receipt's cell MUST NOT contain slice markers (`E_SLICE`).

A **slice object** is a cell object with at least one argument written as the slice marker or as a range object (`E_SLICE` otherwise), or a **version slice** `{"cell": <cell without markers>, "from": <instant>, "to": <instant>}`: the cell's versions with `tx` in `[from, to]`, or (provisional, the rows by value) a **value slice** `{"cell": <cell object with a marker or range>, "value": <typed scalar>}`: the cells of that slice whose value is this one (15.13). Its **slice id** is SHA-256 of its canonical bytes; for an unbounded slice it is the cell id above. Slice objects appear in manifests (15.13), never in a receipt's `cell`; they have no cell URI in this revision.

**Which shape.** An object whose members are exactly `cell`, `from` and `to` is a version slice; one whose members are exactly `cell` and `value` is a value slice (provisional); any other slice object is read as a cell object (so `{"cell", "from"}` is `E_SCHEMA`, for its missing `args`). In a slice object's arguments, `"*"` is the slice marker, an object whose members are exactly `hi`, `lo` and `type` is a range object, and any other value is read as a typed scalar (so `{"type", "value", "lo"}` and `{"hi", "lo", "step", "type"}` are `E_SCHEMA`). Every member of a range object is a string (`E_SCHEMA`).

**Check order.** Structure first, over the whole object (`E_SCHEMA`), then canonical form:
- *A cell-shaped slice object* is checked like a cell (4.4, 4.5): the argument count, then each argument in JCS order of names (its name, then its value), then `fn`, `fn_hash`, `ns` and the 512-character function name. Within a range object, `type` comes first (a type name, and one of `date`, `instant`, `number`, `string`, `integer`, `year`, `month`: booleans and blobs have no ranges, `E_CANON_TYPE`), then `hi`, then `lo`, each in that type's lexical form. Last, a slice object with no open or ranged argument is `E_SLICE`.
- *A version slice*: its `cell` is checked whole, as a cell (its own name limit included), then for slice markers (`E_SLICE`), then `from` and `to` (`E_CANON_INSTANT`).
- *A value slice* (provisional): its `cell` as a cell-shaped slice object, then `value` as a typed scalar; a `blob` is `E_CANON_TYPE`.

**Empty is not an error.** A range with `lo` after `hi` is empty, and so is a version slice with `from` after `to`. Neither end has to be a value any cell holds.

A cell binds every argument its function declares, and no others. Arguments are never optional: an open argument is written as a slice explicitly.

### 4.5 Limits

| Limit | Value | Applies to |
|---|---|---|
| `name` | 64 | characters in a function name, path segment, argument name or code language (a path segment that is a DNS name takes 2.1's 253 instead, since `spec-0.6.1`, 2.3) |
| `function_name` | 512 | characters in `<namespace>/<function>` |
| `args` | 32 | arguments per function or cell |
| `number` | 128 | characters in a number |
| `string` | 1024 | UTF-8 bytes in a string value |
| `summary` | 1024 | UTF-8 bytes in a receipt summary |
| `body` | 1048576 | UTF-8 bytes in a function body |
| `inputs` | 4096 | entries in a receipt's or descriptor's `inputs` |
| `licence_spdx` | 64 | characters in an SPDX licence identifier |
| `licence_url` | 512 | characters in a licence URL, or in a `public:` licence (the whole string, prefix included, since `spec-0.6.2`) |
| `keys` | 64 | keys in one key publication |
| `extent` | 4096 | values in an argument's extent (7) |
| `members` | 1048576 | member receipt hashes in a slice manifest (15.13) |
| `declarations` | 64 | function names in a key document's `declarations` (9.2; since `spec-0.4.3`) |
| `declaration_entries` | 16 | entries for one declared function name (9.2; since `spec-0.4.3`) |

Exceeding a limit fails with `E_CANON_LIMIT`, except in the key document: one with more than 64 keys, more than 64 declared names or more than 16 entries for one name is rejected whole, with `E_KEY_DOC` (9.2). DNS's own limits (63-character labels, 253-character names) are part of the DNS grammar and fail with `E_CANON_NAME`.

Order of checks:
- **Values and names.** A value or name is checked against its lexical form first and its length limit second. An argument name is then checked for reserved names.
- **Containers.** For an argument map, the count is checked before its members, and members are checked in JCS order of names. For an `inputs` array, its entries are checked first, then that they are strictly ascending (`E_CANON_SET`), then the count (`E_CANON_LIMIT`).
- **Function names.** The 512-character `function_name` limit applies to `ns + "/" + fn` also when they are carried separately. It is checked after both parts are valid; in cells and references, after all their own members.

## 5. Cell URIs and response envelopes

### 5.1 Grammar

```
cell-uri   = "cell://" namespace "/" name [ "?" query ]
query      = params [ "&" pin-param ] [ "&" asof-param ] / pin-param [ "&" asof-param ] / asof-param
pin-param  = "fn_hash=" 64LHEX                ; since spec-0.4.2
LHEX       = DIGIT / "a" / "b" / "c" / "d" / "e" / "f"
params     = param *( "&" param )
param      = arg-name "=" arg-value
asof-param = "asof=" instant
arg-value  = "*" / *( literal / pct-encoded )
literal    = ALPHA / DIGIT / "-" / "." / "_" / "~" / ":"
pct-encoded = "%" UPHEX UPHEX
UPHEX      = DIGIT / "A" / "B" / "C" / "D" / "E" / "F"
```

`namespace`, `name` and `instant` are as in sections 2 and 3. The outer grammar is `"cell://" path [ "?" query ]`. The path is split at its last `/` into namespace and function, and both are checked as names (2.3: since `spec-0.6.1` a segment of the namespace after the host may be a DNS name, so `cell://datumesh.com/relay/ecb.europa.eu/fx_reference?…` parses, the namespace being `datumesh.com/relay/ecb.europa.eu`; the function is the text after the last `/`, which is a name, so a DNS name there is `E_CANON_NAME`): no `/`, an empty segment or an empty function name is `E_CANON_NAME`. A parameter is split at its first `=`: a value runs to the next `&` and may contain `=`, which then fails percent-encoding (`a=b=c` is `E_CANON_PERCENT`). A cell URI has no fragment, no userinfo, no port and no empty query. The authority is the text between `cell://` and the first `/` (or `?`, or the end); an `@` or `:` in it is `E_PARSE_URI`, so `cell://user@rates.example.org/…` and `cell://rates.example.org:443/…` are rejected, not corrected. Failures of this outer grammar are `E_PARSE_URI`. Invalid names inside it are `E_CANON_NAME`.

Example:

```
cell://ecb.europa.eu/fx_rate?base=EUR&date=2024-03-15&quote=USD&asof=2024-03-16T09:00:00.000000Z
```

**Pinning** (since `spec-0.4.2`). `fn_hash=` followed by a function hash pins the reference to that function (4.3): it comes after the arguments and before `asof`, outside their order, as `asof` is:

```
cell://ecb.europa.eu/fx_rate?base=EUR&date=2024-03-15&quote=USD&fn_hash=<64 hex digits>&asof=2024-03-16T09:00:00.000000Z
```

A pinned URI asks for exactly the function a receipt cites, which its name may no longer, or not yet, be bound to. `fn_hash` is therefore reserved as an argument name (2.4), so the pin and an argument cannot be confused.

### 5.2 One URI per reference

The URI is canonical: every cell reference has exactly one URI, and every accepted URI maps back to it.

- **Ordering.** Arguments appear in ascending order of name (byte order; names are ASCII), each exactly once. `asof`, if present, is last and is not part of that ordering; `fn_hash`, if present, comes just before it (or last), and is not part of it either. Out of order: `E_CANON_ARG_ORDER`. Repeated: `E_CANON_ARG_DUPLICATE`.
- **Completeness.** Every argument the function declares appears. A missing argument is `E_ARG_MISSING`; an undeclared one is `E_ARG_UNKNOWN`.
- **Percent-encoding.** A value is the UTF-8 encoding of its lexical form. Bytes that are `literal` characters appear as themselves; every other byte appears as `%` plus two uppercase hex digits. Lowercase hex, encoding a literal character (`%41`), an unencoded non-literal character (raw `ü`, `+`, space), or bytes that are not UTF-8 all fail with `E_CANON_PERCENT`. `+` is never a space. Space is `%20`.
- **Values.** Numbers, dates and instants appear in their lexical forms (instants keep their literal `:`), and so, since `spec-0.7.3`, do integers, years and months (`n=42`, `year=2024`, `month=2024-03`), whose characters are all `literal`. Strings and blobs are encoded as above, so a blob's `:` stays literal and its `/` and `+` become `%2F` and `%2B`. The empty string is `name=`. Booleans are `true` or `false`; anything else is `E_CANON_TYPE`. Decoded values follow section 3, so `Zu%CC%88rich` (NFD) fails with `E_CANON_STRING`.
- **Slices.** A bare `*` is the slice marker. The string `"*"` is encoded `%2A`, so the two cannot be confused.

The URI does not carry types. To turn a URI into a cell reference, a resolver looks up the function by name. The descriptor's signature then gives each argument's type, which the resolver needs anyway. Because a slice is always written explicitly, the URI of a full cell and the URI of a slice never differ only by an omission. This keeps omission free to mean an error.

### 5.3 HTTPS mapping

On a mesh host `<mesh>`, the cell URI `cell://<rest>` is served at:

```
https://<mesh>/cell/<rest>
```

`<rest>` is copied byte for byte, query included. The mapping is reversible by stripping the prefix. `<mesh>` is a DNS name (2.1), served on the default HTTPS port: no port, no IP address, no userinfo. An unrooted host's name never resolves (2.5); a client reaches such a mesh at the endpoints of its mesh document, which may be loopback URLs (9.6, since `spec-0.5.0`).

### 5.4 URI to reference and back

`parse(uri, signature)` checks, in order:

1. the outer grammar, entirely before any name: the URI starts with `cell://`, contains no `#`, has no userinfo or port, and, if it contains `?`, the text after it is non-empty and each `&`-separated parameter contains `=` (`E_PARSE_URI`);
2. the namespace and function names;
3. parameter names. If the last parameter is named `asof`, it is the asof parameter; then, if the last remaining one is named `fn_hash`, it is the pin (since `spec-0.4.2`). Each other parameter, left to right, is checked completely before the next:
   1. if its name is `asof`: `E_CANON_ARG_DUPLICATE` when there is an asof parameter, otherwise `E_CANON_ARG_ORDER`; likewise for `fn_hash` and the pin;
   2. its name (`E_CANON_ARG_NAME`, or `E_CANON_LIMIT` when longer than 64), then reserved names (`dm_…`: `E_CANON_ARG_NAME`);
   3. equal to the previous parameter's name: `E_CANON_ARG_DUPLICATE`;
   4. sorting before it: `E_CANON_ARG_ORDER`.

   So a repetition that is not adjacent is reported as an ordering error;
4. the argument count;
5. the signature, then the arguments against it. The signature must be an object with an `args` object whose members are objects with a string `type`; otherwise `E_SCHEMA`, checked in JCS order of names. Then unknown arguments (`E_ARG_UNKNOWN`), then missing ones (`E_ARG_MISSING`);
6. each value left to right (percent-encoding, then its lexical form). A type name outside the nine is `E_CANON_TYPE` when a value of that argument is read; a slice reads none;
7. the pin, 64 lowercase hex digits (`E_CANON_HEX`; `*` included);
8. `asof`, percent-decoded like a value (`E_CANON_PERCENT`; a bare `*` is not a slice there and fails percent-encoding), then checked as an instant (`E_CANON_INSTANT`).

For a pinned URI, `signature` is that of the descriptor whose hash is the pin, not of the name's binding.

The first failure is reported. `signature` is taken as given: it comes from a descriptor already checked under section 7, and `parse` does not check it again beyond what step 5 needs to read it. The result is a cell reference (4.3) whose typed scalars carry the declared types. `format(reference)` writes the unique URI. For every accepted URI, `format(parse(uri)) = uri`.

### 5.5 Response envelope

A mesh answers `GET https://<mesh>/cell/<rest>` (5.3), `GET` of a job's `poll` URL (below), and since `spec-0.4.2` each request of a batch (5.7) and of the slice endpoint (5.6), with an HTTP status and a JSON body, the **envelope**, served as `application/json`.

**An envelope is the mesh's statement and a receipt is the signer's. Only the receipt is verifiable.** The envelope is not hashed and not signed, and nothing in it changes what a receipt means. Everything a mesh says about a receipt (that it is stale, superseded or recomputed) is therefore said here, outside it, and receipts never change to carry such news. A client parses the envelope with the strict rules of 6.1.

The envelope is an object whose `outcome` decides which other members it has. A member not listed for the outcome is not allowed.

| `outcome` | HTTP status | Required members | Optional members | Meaning |
|---|---|---|---|---|
| `ok` | 200 | `receipt`, `trust` | `superseded_by`, `reason`, `fn_hash`, `resolved`, `shadows`; provisional, `checks` | The receipt is for the requested cell, its `asof` is at or before the requested `asof`, and the mesh asserts that it is the cell's latest version known as of the requested `asof`. |
| `stale` | 200 | `receipt`, `trust`, `age_seconds` | `superseded_by`, `reason`, `fn_hash`, `resolved`, `shadows`; provisional, `checks` | As `ok`, except that the mesh cannot assert that the receipt is current: it could not get a current answer and serves the last receipt it knows. |
| `not_covered` | 404 | none | `fault` or `error`, `fn_hash`, `resolved`, `shadows`; since `spec-0.7.0`, with a withdrawal, `receipt`, `trust` and `reason` in place of `fault` and `error`; with a label's answer (16.7), `reason` alone; since `spec-0.7.1`, with `E_LISTED_ELSEWHERE`, `mesh` and `name` (both required); provisional, with the fault `E_FORMULA_STOP`, `stop` (required) | The mesh has no receipt for this cell: it does not serve the function, or the cell has no value. With `fault`, the cell is a computed cell whose evaluation faulted (15.12): it has no value, deterministically, and this is not missing data. With `error` (`E_NAME_UNBOUND`, since `spec-0.4.2`), the name is not bound as of the requested `asof`: it may be bound later, so this is not a malformed request. With `error` `E_NAMESPACE_SUSPENDED` (since `spec-0.5.0`), the mesh did not import the cell from another mesh because the source namespace is suspended (9.9). Since `spec-0.7.0`, with `receipt`, the cell's latest version as of the `asof` is a withdrawal (8.1): the cell has no value from its `asof` on, and `reason` is its `withdrawn` text. With `error` `E_LISTED_ELSEWHERE` (since `spec-0.7.1`), the name is listed by this mesh from another mesh: the mesh holds its description, not its cells, and `mesh` and `name` say where the name is read. |
| `unlicensed` | 403 | none | `fn_hash`, `resolved`, `shadows` | The requester may not receive this cell; or, since `spec-0.4.3`, the mesh may not compute this cell under the inheritance rule (8.5). |
| `payment_required` | 402 | `quote` | `fn_hash`, `resolved`, `shadows` | The cell is available for the quoted price. |
| `rate_limited` | 429 | `retry_after_seconds` | `fn_hash` | Too many requests. The mesh SHOULD also send the `Retry-After` header with the same value. |
| `bad_request` | 400 | `error` | `fn_hash`; provisional, with `E_FORMULA_UNBOUNDED` (5.6), `detail` | The request is malformed (since `spec-0.6.0`, for a `whatif` request (5.9): `E_WHATIF_UNSUPPORTED`, a `solve` the mesh does not offer, and the override errors `E_SLICE_MEMBER`, `E_CANON_ARG_DUPLICATE` and `E_CANON_TYPE`, the last two being parse codes): the cell URI does not parse, it has a slice marker at `/cell` (`E_SLICE_AT_CELL`, since `spec-0.4.2`), or, at a job URL, the job is unknown or expired; since `spec-0.5.0`, a short id is ambiguous, or a call's key is not canonical or not a key encoding (5.8). |
| `error` | 500-599 | `error` | `cycle` (since `spec-0.6.0`), `detail`, `fn_hash`, `resolved`, `shadows` | The mesh failed to produce an answer. With `E_FOREIGN_UNAVAILABLE` (since `spec-0.4.3`) the status is 502 and `detail` is required. |
| `pending` | 202 | `job`, `estimate_seconds`, `poll`, `request` | none | The mesh has accepted the request and is still computing the answer; the answer will be at `poll` (since `spec-0.4.1`). |
| `scenario` | 200 | `scenario` | `fn_hash`, `resolved`; provisional, `checks` | Since `spec-0.6.0`: the answer to a whatif request (5.9), a read with overrides. It is never a fact: it is not signed, stored or served as a cell's receipt, and it carries no `receipt` and no `trust`. |

Members:

- `outcome`: one of the ten strings above (`scenario` since `spec-0.6.0`).
- `receipt`: a receipt object (section 8), embedded as JSON. For `ok`, it is the cell's latest version as of the requested `asof`, which may have been signed at an earlier `asof`. For `stale`, it is the last receipt the mesh knows for the cell.
- `trust`: what the mesh asserts about how the receipt was produced. "The mesh" is the host the request was sent to; "the signer" is the host of `computed_by`:

  | `trust` | When a mesh uses it | What a client checks |
  |---|---|---|
  | `primary` | The signer equals the host of `cell.ns` (2.3), `inputs` is empty, and the receipt has no `source` (since `spec-0.6.0`): the publisher answered from its own records. | Exactly when this holds, from the receipt alone. |
  | `computed` | Not primary, and the signer is this mesh: it evaluated the cell itself and signed the receipt, and it serves what recomputation needs (the descriptor, every input receipt and manifest, at its endpoints, 9.6). Since `spec-0.4.2`. | Not primary; and, when the client knows the host it asked, that the signer is that host. Recomputation (10.1 step 7) is then the client's to do. |
  | `verified` | Not primary, the signer is another host than this mesh, and this mesh recomputed the receipt (10.1 step 7) and it matched. | Not primary, and, knowing the host asked, that the signer is another host. That the recomputation happened is the mesh's claim. |
  | `unverified` | Not primary, the signer is another host than this mesh, and this mesh did not recompute it. | As `verified`. |
  | `relayed` | Since `spec-0.6.0`: the signer equals the host of `cell.ns` (2.3), `inputs` is empty, and the receipt has `source`: the publisher signs a value taken from another party. | Exactly when this holds, from the receipt alone. A relayed receipt verifies like any stored receipt: `source` is the signer's statement, and verification does not fetch its `url`. |

  A mesh MUST say `primary` exactly when its condition holds, and, from `spec-0.4.2`, `computed` exactly when the receipt is not primary and it signed it itself: a mesh's own evaluation is never `verified`, which says that a second party checked the signer's work. Since `spec-0.6.0`, a mesh MUST say `relayed` exactly when its condition holds: a relayed receipt's value is its publisher's, so it is never `computed`, and `primary` now also requires that the receipt has no `source`.
- `age_seconds`: a non-negative integer. The number of seconds since the mesh last confirmed that the receipt was the current answer.
- `superseded_by`: the receipt hash (8.3) of a newer receipt for the same cell at a later `tx`. It is not the receipt's own hash. A client fetches that receipt like any other.
- `reason`: a non-empty string saying why the receipt was superseded, typically a correction. It follows the string rules (3.5) with the `summary` limit, and is only present with `superseded_by`, or, since `spec-0.7.0`, with `not_covered`: with a `receipt` it is that withdrawal's `withdrawn` text, and without one it is the reason of a label whose lookup cell is withdrawn (16.7).
- Since `spec-0.7.0`, `receipt` and `trust` of a `not_covered` envelope: both or neither. With a `receipt`, it is a withdrawal (8.1) and both are required; `trust` is checked against the receipt as for `ok` (step 6 below). A `not_covered` with a receipt that is not a withdrawal, or an `ok` or `stale` with a withdrawal, is `E_ENVELOPE`, as is a withdrawal with `fault`, `error` or no `reason`, and a `reason` that is not the withdrawal's `withdrawn`. Without a receipt, a `not_covered` has no `trust`.
- `quote`: an object with exactly `amount`, a number in the form of 3.1 (128 characters at most) greater than zero; `currency`, any currency code listed in `units.md`, withdrawn codes included; and `authorise`, where the requester can pay, an `https://` URL by the licence URL rule (`https://` followed by printable ASCII, at most 512 characters).
- `retry_after_seconds`: a non-negative integer.
- `fault`: one of the formula evaluation faults `E_FORMULA_DIV_ZERO`, `E_FORMULA_DOMAIN`, `E_FORMULA_RANGE`, `E_FORMULA_EMPTY`, `E_FORMULA_ABSENT`, `E_FORMULA_FUTURE`, and since `spec-0.5.0` `E_FORMULA_KEY` (a computed key argument not canonical under its rule, 16.4) and `E_FORMULA_DISPATCH_KEY` (a value outside the dispatch set, 16.6), and (provisional) `E_FORMULA_STOP` (a formula that stops, 15.12) (15.11). With a `whatif` request that had `solve`, `E_WHATIF_NO_SOLUTION` (since `spec-0.6.0`, 5.9) is a request fault and not one of these. Running out of fuel, a cycle and too deep an evaluation are not faults: they are the mesh's failures, an `error` with `E_EVAL_UNAVAILABLE`.
- `stop` (provisional, 15.12): present exactly when `fault` is `E_FORMULA_STOP` (`E_ENVELOPE` otherwise). It is an object with `text`, the text of the `stop` that was reached, exactly as its formula writes it, and optionally `cell`, the call of the cell whose own formula stopped, a canonical call in the form of `resolved.call` (16.7). `text` is a non-empty string under the string rules (3.5), at most 1024 bytes, as the reason of a withdrawal is (8.1); `cell` is a non-empty string, and that the mesh writes it in this form is the mesh's obligation. A mesh gives `cell` unless the `stop` stands in a formula that is no cell, as a calculation asked for by its text, or the reader may not receive that cell (`unlicensed`, `payment_required`): then the text alone. **Every way of asking gives the text**: a cell, an item of a batch (5.7), a job's answer, a scenario (5.9), a page of a slice (5.6), and any interface a mesh or a tool offers besides this specification. An interface that shows a person or a program only the code has not given the answer: the text is what the author wrote for that reader.
- `checks` (provisional, 16.10): what the checks on the figure's way say. It is there only when the request asked for it (`E_ENVELOPE` otherwise), and it is never signed. It is an object with exactly:
  - `agreed`, `explained`, `not_agreed` and `not_checked`: how many checks say each, integers of at least 0, all four always there;
  - `status`: the worst of the four words whose count is not 0, in the order `not_agreed`, `not_checked`, `explained`, `agreed`; `no_check` when all are 0;
  - `first_not_agreed`: 1 to 10 canonical calls of check cells that do not agree, in the form of `resolved.call` (16.7), strictly ascending in JCS order (6.2), no more of them than `not_agreed` counts; present exactly when `not_agreed` is not 0;
  - `unfinished` (optional, `true`): not everything on the way was looked at. `status` is then `not_agreed` when that count is not 0, and `not_checked` otherwise, whatever the other counts are.

  A client checks this form (`E_ENVELOPE`). That the calls are written in their form, and what the counts say, is the mesh's. An answer without `checks` to a request that asked says nothing about the checks: a client MUST NOT show it as `no_check` or as agreed.
- `error`: what failed. For `bad_request`, one of the codes `parse` can raise (5.4): `E_PARSE_URI`, `E_CANON_NAME`, `E_CANON_ARG_NAME`, `E_CANON_ARG_DUPLICATE`, `E_CANON_ARG_ORDER`, `E_CANON_PERCENT`, `E_CANON_TYPE`, `E_CANON_NUMBER`, `E_CANON_DATE`, `E_CANON_INSTANT`, `E_CANON_STRING`, `E_CANON_BLOB`, `E_CANON_LIMIT`, `E_ARG_UNKNOWN`, `E_ARG_MISSING`, and since `spec-0.4.2` `E_CANON_HEX` (a pin), and since `spec-0.7.3` `E_CANON_INTEGER`, `E_CANON_YEAR` and `E_CANON_MONTH`; `E_SLICE_AT_CELL`, a slice marker in a `/cell` request (slices are read at the slice endpoint, 5.6); or, in the answer to a job URL and only there, `E_JOB_UNKNOWN`; and since `spec-0.5.0` `E_SHORT_ID_AMBIGUOUS`, a short id naming more than one cell or object (16.8), and, for a call (5.8), `E_KEY_NORMALISATION`, a string not canonical under its key's or its argument's normalisation (16.4, 7), and `E_KEY_ENCODING`, a malformed key encoding in a class-typed position (16.5); and, provisional, `E_SCHEMA`, a malformed `whatif` request, in the answer to a `whatif` request and only there (5.9), and `E_FORMULA_UNBOUNDED`, at the slice endpoint and only there (5.6). For `not_covered`, only `E_NAME_UNBOUND`, or since `spec-0.5.0` `E_NAMESPACE_SUSPENDED` (a refused cross-mesh import, 9.9), or since `spec-0.7.1` `E_LISTED_ELSEWHERE` (a listed name, with `mesh` and `name`, below), and not with `fault`. For `error`, any code in 10.2 except exactly these, which no `error` envelope carries: the client's codes `E_ENVELOPE` and, since `spec-0.5.0`, `E_DESCRIBE`; the request codes `E_JOB_UNKNOWN`, `E_SLICE_AT_CELL`, `E_NAME_UNBOUND` and, since `spec-0.5.0`, `E_SHORT_ID_AMBIGUOUS`, `E_KEY_NORMALISATION` and `E_KEY_ENCODING`; since `spec-0.6.0`, the whatif codes `E_WHATIF_UNSUPPORTED` and `E_WHATIF_NO_SOLUTION`; and, since `spec-0.5.0`, the define and write codes `E_UNROOTED_INPUT`, `E_NAMESPACE_SUSPENDED` and the eight class codes `E_CLASS_MEMBER`, `E_CLASS_PARENT`, `E_CLASS_INHERIT`, `E_CLASS_OVERRIDE`, `E_CLASS_FINAL`, `E_CLASS_METHOD`, `E_CLASS_INTERFACE` and `E_CLASS_OWNER`; and, since `spec-0.7.1`, `E_LISTED_ELSEWHERE`, a `not_covered` code, and `E_KEY_NOT_HELD`, a code of the reference mesh's convenience routes that no protocol envelope carries (5.6). It is, for example, `E_INPUT_UNAVAILABLE`, or `E_EVAL_UNAVAILABLE` when the mesh could not evaluate the cell's function. The exact status of an `error` envelope is the mesh's choice within 500-599, except for `E_FOREIGN_UNAVAILABLE`, which is answered with 502; a client reads the outcome, not the status.

  **`E_FOREIGN_UNAVAILABLE`** (since `spec-0.4.3`): the cell belongs to another mesh (its namespace is foreign to the mesh or resolver asked), and that mesh could not be reached: no HTTP response came back, because the asked party is offline, or of a network, DNS, TLS or timeout failure, or a refused connection; `detail` says which. A resolver (a local one that is offline, for example) and a mesh doing a cross-mesh fetch (9.6) both answer it, with outcome `error` and HTTP 502. Unlike `E_MESH_DOC`, which the resolving party reports when a foreign host did answer but its mesh document could not be retrieved with a 200, is malformed, or disagrees with the key document (9.6), `E_FOREIGN_UNAVAILABLE` says that the foreign host gave no answer at all. Unlike `E_INPUT_UNAVAILABLE`, a verification code (10.1 step 7.5) for an input receipt that was not obtained or has another hash, it is never a verification result.
- `cycle` (since `spec-0.6.0`, 15.12): an optional member of an `error` envelope whose `error` is `E_EVAL_UNAVAILABLE`, when the evaluation failed on a cycle. It is an object with exactly `path`, an array of at least two calls (5.8), each a canonical call string, whose first and last are equal (the cell that reappeared, and the reads between), and `fixes`, a non-empty array of distinct strings from `asof`, `lag`, `step` and `solver`, in that order. `asof` reads the cell as of an earlier instant, `asof(c, T)`, so that a rebind reading the old value is not a cycle; `lag` reads the previous period; `step` adds an iteration argument; `solver` uses `whatif` with `solve` (5.9). With any other outcome or code, `cycle` is `E_ENVELOPE`. Each call of `path` is a canonical call in the form of `resolved.call` (16.7): a qualified callee, optionally pinned, every argument labelled, the labels in ascending order, each once. A client checks that each is a string; that the mesh writes them in this form is the mesh's obligation.
- `resolved` (since `spec-0.5.0`, 16.7): what a short call resolved: an object with exactly `call`, the full canonical call (a non-empty string), `resolutions`, an array of objects with exactly `from`, `kind` and `to`, all strings, `kind` one of `alias`, `default`, `lookup` and `method`, where a `lookup` resolution also has `asof`, an instant (the label, the key and the instant its lookup cell was read as of, 16.7), and optionally `aliases_tx`, an instant. It is the mesh's statement, as every member: a client that sent a short call binds the answer (step 5) to the cell of `resolved.call`, which it parses as any call (5.8).
  - Since `spec-0.7.0` (K8, K10, K13): a `chain` resolution (16.7) is an object with `asof`, `from`, `kind` and `to`, as a `lookup` is; a `default` resolution's `to` is the lexical value of the literal it took (7). A label's `from` is the label as written.
- `shadows` (since `spec-0.5.0`, 16.9): an object with exactly `class`, a class name, and `reference`, a class hash: the class name this mesh binds to another hash than the reference class of that name.
- `detail` (since `spec-0.4.3`): present exactly when `error` is `E_FOREIGN_UNAVAILABLE` (one exception, provisional: at the slice endpoint `E_FORMULA_UNBOUNDED` may carry a `detail` of its own, 5.6), and then one of `offline` (the asked party has no network, or is configured not to use it), `network` (any other network failure), `dns` (the foreign host's name did not resolve), `tls` (the TLS handshake or the certificate failed), `timeout` and `refused` (the connection was refused).
- `mesh` and `name` (since `spec-0.7.1`, D126): present exactly when `error` is `E_LISTED_ELSEWHERE`, and then both. **`E_LISTED_ELSEWHERE`**: the name is listed by this mesh from another mesh (16.8); this mesh holds its description, not its cells. `name` is the full function name (2.3) it lists, and `mesh` is the origin of that name's host: exactly `https://<host>`, with no path, no port and no trailing `/`, or, for a name under an unrooted host (2.5), a loopback origin as 9.6 defines it (`http://`, a loopback address, an optional port). A `mesh` that is not the origin of `name`'s host is `E_ENVELOPE` (`invalid/envelope-listed-elsewhere-mesh-other-host`). A client reads the name from that mesh, resolving its host as any host (9.6, 9.10), never from the mesh it asked. A verifier treats the answer as it treats `E_NAME_UNBOUND`: a well-formed `not_covered`, never a verification result. A mesh answers it at every read of a listed name: `/cell`, the slice endpoint (5.6), versions (9.8), a batch's items (5.7) and a call (5.8).
- `fn_hash` (since `spec-0.4.2`): 64 lowercase hex digits, the function the answer is of: **the echo of a pin**. An envelope answering a pinned request MUST carry it, equal to the pin, except `rate_limited` and `bad_request` (which may not have got as far as reading it) and `pending` (whose `request` echoes it). An envelope answering an unpinned request MAY carry the hash the name resolved to. With a receipt, it MUST equal the receipt's `cell.fn_hash`.
- `job` (`pending`): the job id, 32 to 64 lowercase hex digits (`[0-9a-f]{32,64}`) encoding at least 128 bits drawn from a cryptographically secure random generator. It is unguessable because it is a capability: whoever holds it can fetch the result.
- `estimate_seconds` (`pending`): a non-negative integer, the mesh's estimate of the seconds until the result is ready. It is a hint: a client MAY poll earlier or later.
- `poll` (`pending`): the URL of the job, `https://` followed by printable ASCII, at most 512 characters, ending `/jobs/<job>` with this envelope's `job`. The text between `https://` and the next `/` is a DNS name (2.1): so an empty host (`https:///jobs/…`), a port, userinfo, an IP address or a query right after the host is `E_ENVELOPE`. A mesh serves it on its own host. Whether it is the host the client asked, the envelope check cannot know, since an envelope does not name that host: **the client's HTTP layer MUST check that `poll` names the host it sent the request to, and MUST NOT send it otherwise**. A `poll` on another DNS name therefore passes the envelope check (`envelope/pending-poll-other-host`). Since `spec-0.5.0`, `poll` may instead be a loopback URL (9.6) when the request was sent to an unrooted mesh: it passes step 3a only when the request description names that mesh (`mesh`, an unrooted host), and the client's HTTP layer MUST send it only to the origin it sent the request to (`envelope/pending-poll-loopback-unrooted`; a rooted mesh, or no `mesh` named: `invalid/envelope-pending-poll-loopback-rooted`, `invalid/envelope-pending-poll-loopback-no-mesh`).
- `request` (`pending`): the original request, echoed: an object with exactly `cell_id`, the requested cell id (64 lowercase hex digits), `asof`, the requested `asof` as an instant, if and only if the request carried one, and `fn_hash`, the pin, if and only if the request was pinned (since `spec-0.4.2`); provisional, and `checks`, `true`, only if the request asked for the checks (16.10). Without it the job's answer will not give them.

**Integer members.** `age_seconds`, `retry_after_seconds` and `estimate_seconds`, and since `spec-0.4.2` an item's `status` in a batch (5.7), and (provisional) the counts of `left_out` (5.6) and of `checks`, are JSON numbers written `0` or `[1-9][0-9]*`: no fraction, no exponent, no sign, and at most 2^53 - 1. So `30.0`, `3e1` and `-0` are `E_ENVELOPE` (and `200.0`, `2e2` or `true` as an item's `status`). They are the only JSON numbers in this specification, which is possible because envelopes and batches are never hashed.

A client checks an envelope in this order and reports the first failure:

1. Parse the body as strict JSON (6.1).
2. Check the members against the table and the rules above (`E_ENVELOPE`). Here `receipt` need only be an object. Every failure of a member's rule is `E_ENVELOPE`, including the rules `reason`, `quote` and `superseded_by` borrow from other sections.
3. Check that the HTTP status matches `outcome`, and since `spec-0.4.3` that an envelope carrying `E_FOREIGN_UNAVAILABLE` has 502 (`E_ENVELOPE`).
3a. Check what the request decides without the receipt (`E_ENVELOPE`), in this order: `E_JOB_UNKNOWN` only in the answer to a job URL; (provisional) `checks`, here and in an echoed `request`, only when the request asked for it; the pin echo (since `spec-0.4.2`): when the request was pinned, `fn_hash`, when present, equals the pin, and is present except for `rate_limited`, `bad_request` and `pending`; for `pending`, the echoed `request` equals the request made (the same `cell_id`, and `asof` and `fn_hash` each present exactly when the request carried one, with the same value), its `job` is the job polled when the envelope answers a job URL, and its `poll` is on the host asked when the client knows it, or, since `spec-0.5.0`, a loopback URL when the client names an unrooted mesh asked, and only then.
4. If there is a receipt, verify it through step 6 of 10.1, with that procedure's codes.
5. **The receipt answers the request** (`E_ENVELOPE`). Its cell id (4.4) MUST equal the id of the cell requested. That is, the cell the request's URI denotes, resolved to the `fn_hash` the client used. If the request carried `asof`, the receipt's `asof` MUST be at or before it, for `ok` and `stale` alike. If the request carried no `asof`, it asked for the mesh's "now", and the client accepts any receipt `asof`. (A `pending` envelope and the request codes are bound at step 3a. For a whatif request, step 5 is the one of 5.9.)
6. Check `trust` against the receipt, as above: `primary` and `relayed` exactly when their conditions hold, then, when the client knows the host it asked (below), `computed` exactly when that host signed a receipt that is neither primary nor relayed (since `spec-0.6.0`); then that `fn_hash`, when present, equals the receipt's `cell.fn_hash`; then that `superseded_by` differs from the receipt's hash (all `E_ENVELOPE`). Since `spec-0.7.0`, a withdrawal in `not_covered` is checked in the same way, with `trust` required.

A receipt states a cell's value as of its own `asof`, and that value stands until the cell's next version. So one receipt answers every `asof` from its own up to the next version's, and a mesh serves it as `ok` for all of them without anything being re-signed. The two outcomes that carry a receipt differ only in what the mesh asserts about it:

- `ok`: the receipt is the cell's latest version known as of the requested `asof` (as of now, when none was requested);
- `stale`: the mesh cannot assert that. It serves the last receipt it knows, and `age_seconds` says how long ago it last confirmed it as current.

On the wire, the two are always told apart: by `outcome`, and by `age_seconds`, which `stale` requires and `ok` forbids.

A receipt of an **asof-dependent** function (one whose body reads `asof()`, 15.12) states a value as of its own `asof` only: its value may change with the asof alone. A mesh MUST NOT serve such a receipt as `ok` for a requested `asof` other than its own; it evaluates again, or answers `stale`. A client cannot check this without the descriptor, so step 5 is unchanged. A client checks the same binding for both (step 5): the cell, and an `asof` at or before the one requested. It cannot check either assertion. Whether an `ok` receipt is in fact the latest version, and how old a `stale` one is, are the mesh's claims (12); a client that doubts them asks another mesh.

Step 5 needs the request, which the envelope does not contain. A client MUST perform it; a library takes the requested cell id and `asof` as inputs, and since `spec-0.4.2` the pin (`fn_hash`) when the request had one, (provisional) `checks`, `true`, when it asked for the checks (16.10), and optionally the host the request was sent to (`mesh`, a DNS name). Without `mesh`, `computed` is accepted for any receipt that is not primary, and `poll` for any DNS name (but no loopback URL, since `spec-0.5.0`): comparing them with the host asked is then the client's own check, which it MUST make before it relies on `computed` or sends a `poll`. A malformed request description is the caller's error. It is not an `E_*` code: libraries report it the way their language reports a misused function, before looking at the envelope, and never compare a malformed member as given (it would match nothing, and the mesh would be blamed for the caller's mistake). Malformed means (since `spec-0.4.2`, completely): a `cell_id` or `slice_id` (5.6) that is not 64 lowercase hex digits, or neither of them; an `asof` that is not an instant; a request `job` that is not 32 to 64 lowercase hex digits; a pin `fn_hash` that is not 64 lowercase hex digits; (provisional) a `checks` other than `true`; a `mesh` that is not a DNS name (2.1); a cursor `after` (5.6) that is not an object, or whose values are not typed scalars (4.1, section 3); and a member the description does not have (`job` and `after` belong to a cell request and a page request respectively). Since `spec-0.6.0`, a whatif description is malformed in the same way when its `overrides` is not an array of well-formed canonical overrides (5.9), when it is empty without `solve`, when it has more than 64 entries, when its overrides are not sorted by id or repeat one, when its `solve` is not 64 lowercase hex digits, or when it has `solve` without `overrides`: the caller's error, not an `E_*` code. A batch's request descriptions (5.7) are checked, all of them, before its body. For outcomes without a receipt there is nothing to bind. Without it, a mesh could answer with a valid receipt for a different cell.

An envelope that passes says only that this mesh made a well-formed statement, about the requested cell, citing a receipt that its signer signed.

**Jobs** (since `spec-0.4.1`). A mesh that cannot answer within the request's time MAY answer `pending` (202) instead of waiting. It carries no receipt and no `trust`: it states nothing about the cell. The client then fetches `GET <poll>`:

- **While the job is running**, the answer is a `pending` envelope again, with the same `job` and `request`; `estimate_seconds` may change.
- **Once the job is done**, the answer is the envelope that the `/cell` request would have returned: any outcome but `pending`, with the HTTP status of that outcome. It is **bound to the original request, never to the job URL**: the client checks it as in steps 1-6, with step 5 against the original request's cell id and `asof` (the ones the client sent, which the `pending` envelope echoed). An answer that fails that binding is `E_ENVELOPE`, however well-formed. A job never ends in `pending`; a mesh that gives a job up answers `error`, for example with `E_EVAL_UNAVAILABLE`. A mesh applies the same licence, payment and rate rules at the job URL as at `/cell`.
- **An unknown or expired job** is `bad_request` (400) with `E_JOB_UNKNOWN`. A mesh keeps a job, and a completed job's result, **while the mesh runs**: for at least 300 seconds after it first serves the result, and SHOULD keep a result not yet served at least 300 seconds after the job completes. Jobs need not survive a restart (since `spec-0.4.2`: the 300 seconds hold only while the mesh runs). After that, or after a restart, the id is unknown. A client that gets `E_JOB_UNKNOWN` sends the original request again.
- **A repeated request** (since `spec-0.7.1`, D128). A client that holds a job's `poll` follows it, and does not send the original request again while the job is known; it sends it again only after `E_JOB_UNKNOWN`. A request **matches** a job when it names the same cell id, the same pin or none, and the same `asof` or none, and (provisional) when both or neither ask for the checks (16.10): the job's `request`. A mesh MAY answer a request that matches a running job with that job's `pending` envelope (`envelope/pending-reused-for-repeat`), and a request with a named `asof` that matches a completed job with that job's envelope, for as long as it keeps the job (above) (`envelope/job-result-reused-for-named-asof`). Both are the answers the request would have had and bind as any answer to it (step 3a for `pending`, step 5 otherwise), so no client check changes; a job that does not match the request fails that binding (`invalid/envelope-pending-reused-other-asof`). A request without `asof` asks for the mesh's now, which moves, and is never answered from a completed job. The mesh applies the request's own licence, payment and rate rules.

A library takes the job polled as a third member of the request description (`{"cell_id", "asof"?, "job"}`); with it, an envelope may be `bad_request` with `E_JOB_UNKNOWN`, and a `pending` one must carry that `job`. Without it, the request was a `/cell` request.

**Answers for a past asof are immutable** (since `spec-0.4.2`). A mesh MAY serve an answer whose requested `asof` is in the past as immutable (for example `Cache-Control: immutable`), and caches MAY keep it forever. A correction recorded later with a `tx` before that `asof` (a backdated correction) does not change it: the old receipt stays a valid statement for its range, as of what was known (8.2, D31). A client wanting the corrected view asks at a later asof, at or after the correction's; the mesh MAY also point from a fresh answer to the correction with `superseded_by`.

*Rationale.* Binding the result to the original request is what makes polling safe: a job URL names no cell, so a result checked against it would bind to nothing, and a mesh could hand a client another cell's receipt. An unknown job is not `not_covered`, which would state that the cell has no receipt when nothing is known about the cell; not `error`, since the mesh did not fail; and not distinguished from an expired one, so that answers do not reveal which ids were ever issued. It is the request that no longer names anything, so it is a `bad_request`, and the client's remedy is the same as for a lost job: ask again. 128 bits make an id unguessable in any number of attempts a mesh would serve; 300 seconds cover a client's retries after a lost response.

### 5.6 Slices

Since `spec-0.4.2`. A mesh answers `GET https://<mesh>/slice/<rest>`, where `<rest>` is the rest of the cell URI of a slice (at least one argument `*`), with the members of that slice as of the requested `asof` (now when absent), in pages. An answer is an envelope of 5.5. `stale` and `pending` are not answers of the slice endpoint (`E_ENVELOPE`); every other outcome but `ok` keeps its meaning and members (a name unbound is `not_covered` with `E_NAME_UNBOUND`, and since `spec-0.7.1` a listed name `not_covered` with `E_LISTED_ELSEWHERE`, `mesh` and `name`, 5.5); `ok` is a **page**:

| Member | Required | |
|---|---|---|
| `outcome` | yes | `"ok"` |
| `slice` | yes | The slice object (4.4) requested, with the function hash its name resolved to (or the pin). |
| `members` | yes | An array of member envelopes: each an `ok` or `stale` envelope of 5.5 (with `receipt`, `trust` and that outcome's other members, without an HTTP status of its own) for one cell of the slice that has a value as of the `asof`. A cell without a value is not a member and does not appear; since `spec-0.7.0`, neither does a cell whose latest version as of the `asof` is a withdrawal (8.1), and a member that is a withdrawal is `E_ENVELOPE`. |
| `next` | no | The URL of the following page: `https://`, the mesh's host (a DNS name), then a path; at most 512 characters; or, since `spec-0.5.0`, a loopback URL (9.6) when the request names an unrooted mesh asked, and only then. Absent on the last page. |
| `fn_hash` | no | As in 5.5; it MUST equal `slice`'s `fn_hash`. |
| `left_out` | no | Provisional (the class layer): for a slice of a computed function, how many of its cells in this page's range gave no member, and why: an object with exactly `count`, an integer of at least 1, and `reasons`, an object from a code, or an outcome of 5.5 other than `ok`, `stale` and `scenario`, to an integer of at least 1, whose values add up to `count`; and `stops`, present exactly when `reasons` has `E_FORMULA_STOP`, an object from the text of a `stop` (15.12) to how many cells gave it, whose values add up to that reason's (`E_ENVELOPE` otherwise). Absent when none was left out. |

**Checks** (provisional, 16.10). When the request asks for them, each member has its own `checks`, and the page has none. The `next` of such a page asks for them too.

**Pagination is by key.** Members are in strictly ascending order of their key (15.13: the slice's open arguments in ascending name order, each in its type's order), across pages: every member of a page has a key after every member of the previous page. A mesh chooses the page size and the form of `next` (the reference mesh writes `limit=` and `after=`, the last key); a client follows `next` as given, on the host it asked, and nothing else. An empty `members` is an empty slice or an empty last page; or, provisional, a page of a computed function's slice with nothing but cells left out, which may have a `next` (below).

**Binding** (`E_ENVELOPE` unless said otherwise). A client checks a page against its request: the slice id it asked for (the slice object it resolved, hashed as in 4.4), the `asof`, the pin, the host asked, and for a following page the key of the last member already received (`after`, an object from each open argument's name to the member's typed scalar). A cursor is compared on the slice's open arguments only, and its other names are ignored; a well-formed cursor that lacks one, or whose value has another type than the members' key (or members whose keys differ in type), cannot be ordered against and is `E_ENVELOPE`; a cursor that is not an object, or whose values are not typed scalars, is a malformed request description, the caller's error (5.5). The checks run in this order, and the first failure is reported: the page itself, then **each member completely**, receipt verification included, before the next member.
1. The page: strict JSON (6.1); its members (`outcome`, `slice` an object, `members` an array, `next` and `fn_hash` by their rules; for any outcome but `ok`, the members of 5.5, and `stale` and `pending` fail); the status (`ok`: 200); step 3a of 5.5 (`E_JOB_UNKNOWN` is never an answer here; the pin echo). For an outcome other than `ok` nothing more is checked.
2. Still the page: `slice` hashes to the requested slice id; the page's `fn_hash`, when present, equals `slice`'s; `next`, when the host asked is known, is on it, and a loopback `next` only when the host asked is known and unrooted (since `spec-0.5.0`); the cursor names every open argument.
3. Then each member in order, completely: its shape (an `ok` or `stale` envelope, with that outcome's members and their rules); its receipt verified as in 5.5 step 4 (with 10.1's codes); its cell a member of the slice (10.1 step 7.5's membership: same `ns`, `fn` and `fn_hash`, fixed arguments equal, open ones any); its `asof` at or before the requested `asof`; `trust`, its `fn_hash` and `superseded_by` as in 5.5 step 6; its key of the same types as, and after, the previous member's key (or the cursor). So a bad signature in one member is reported before a stray member in a later one (`invalid/envelope-slice-member-checks-in-order`).

A page states only that each member is a cell of the slice, signed by its signer. That the members are all the slice's members as of the `asof` is the mesh's claim; a reader that needs completeness reads the slice through a computed receipt's manifest (15.13), whose members hash commits to them.

**A slice of a computed function** (provisional, the class layer). Its cells are those its declared `extent`s list (7, 15.13), each answered as a request for that cell is, with its own receipt and trust; the page claims nothing about a total. A cell that has no value, or fails, is not a member, and **the page says so in `left_out`**: a list that is silently short would be read as whole. The page's range is the cells after the previous page's last, up to this page's last member or, on the last page, to the end of the list, so the counts of a walk add up. A page may have no member and a `next`: its range then ends with the last cell the mesh tried, the one after which its `next` goes on. An open class key with no `extent` of its own, of a computed method of a class with `extent.objects_from` (16.1), stands for the keys of the class's objects as of the `asof`; a program that answers a what-if for such a list takes the objects as the overrides leave them (5.9). The endpoint takes no ranges: a cell URI has none (5.1). A slice with another open argument that declares no `extent` is `bad_request` with `E_FORMULA_UNBOUNDED`, and may carry `detail`, a string (3.5) of at most 1024 bytes saying which argument. A client of an earlier revision reports a page with `left_out` as `E_ENVELOPE`: it refuses the page and does not read it as whole.

**Convenience forms and `E_KEY_NOT_HELD`** (since `spec-0.7.1`, D132). The reference mesh also serves slices in other forms (CSV and Arrow, `format=csv` and `format=arrow`) and an interval route, `/x/interval`. They are that mesh's conveniences, not endpoints of this specification. When such a route is asked for a bound string key value that has no member at any date (a misspelt key: `tenor=10y` where the mesh holds `10Y`), it answers 404 with the JSON body `{"arg", "error", "held", "outcome", "value"}` and no other member: `outcome` `"not_covered"`, `error` `"E_KEY_NOT_HELD"`, `arg` the argument's name (2.4), `value` the string asked for (3.5), and `held` at most 64 values of that argument the mesh holds, distinct strings in key order (by code point): the values it found, not a promise of all (`schemas/key-not-held.schema.json`, `key-not-held/body`). The CSV route sends the same JSON body. A held value with no member in the asked range is still an empty answer. A client checking the body reports a malformed one as `E_ENVELOPE` (`invalid/key-not-held-held-65`). **The JSON protocol `/slice` is unchanged**: an empty slice is a valid answer to such a request (`envelope/slice-empty-for-key-not-held`), and an envelope of a protocol endpoint carrying `E_KEY_NOT_HELD` is `E_ENVELOPE` (`invalid/envelope-key-not-held-at-slice`, `invalid/envelope-key-not-held-at-cell`).

### 5.7 Batches

Since `spec-0.4.2`. A mesh answers `POST https://<mesh>/cells` (the mesh document's `cells` endpoint), whose body is a JSON array of requests (each a cell URI's `<rest>` as in 5.3, or a call as in 5.8), with:

- **200 and a JSON array**, one item per request **in request order**, each an object with exactly `envelope`, the envelope that request alone would have been answered with, and `status`, its HTTP status as an integer (an `error` item carries the exact 5xx the mesh chose). Items answer independently: one item's failure says nothing about another's. A pending item's job is polled as in 5.5. A request that asks for the checks (provisional, 16.10) asks for its own item.
- **Or a refusal of the whole batch**: one envelope with its own status, of outcome `unlicensed`, `payment_required`, `rate_limited`, `bad_request` (for example `E_CANON_LIMIT` for more requests than the mesh accepts in one batch, or a body that is not an array of requests: `E_PARSE_URI`) or `error`.

A client checks a 200 batch as a whole, then item by item (`E_ENVELOPE` for the whole when it fails): the body is an array with exactly as many items as requests; each item has exactly `envelope` and `status`, `status` an integer 100-599. Then each item is checked as an envelope (5.5 steps 2-6, with the item's `status`) against its own request; a failing item is reported in its place, with its code, and does not fail the others. A non-200 response is checked as one envelope of a refusal outcome, with nothing to bind.

### 5.8 Calls

Since `spec-0.4.2`. A request may name a cell as a **call**: a read of the formula dialect (15.3) whose arguments are literals, optionally followed by `?asof=<instant>`. A mesh accepts it wherever it accepts a cell URI's `<rest>` (percent-encoded as any URL path), and it denotes the cell URI it is written as: a call and that URI are the same request.

```
rates.example.org/fx_rate("EUR", "USD", 2024-03-15)?asof=2024-03-16T09:00:00.000000Z
@fx@<64 hex digits>(base: "EUR", quote: "USD", date: 2024-03-15)
```

- The callee is a qualified name or an `@alias` of the mesh's alias map, optionally **pinned**: followed directly, with no space, by `@` and the 64 lowercase hex digits of a function hash (`name@<fn_hash>(args)`). A pin is not an alias: an alias is `@` at the start of a name, a pin `@` after one. The URI of a pinned call carries `fn_hash=` (5.1).
- Arguments are positional (bound by the callee's `signature.order`, 15.5; a callee without `order` takes labels only) or labelled (`name: value`), positional first. An argument that begins with a name directly followed by `:` is labelled.
- **A request has no variables** (since `spec-0.5.0`, D91). Every argument, a receiver's key (16.3) or a function's argument, is read by the **declared type of its position**, exactly as a URI value is (5.4): in a `string` position an unquoted token is that string, in a `number`, `date`, `instant` or `boolean` position it is that literal, in an `integer`, `year` or `month` position (since `spec-0.7.3`) it is read as below, and in a class-typed position (a class-typed key, or an argument declaring `classes`, 7) the value is a key encoding (16.5), written as the object (`iso.example.org/currency(EUR)`) or as a quoted encoding. A value is a string in double quotes (`""` for a quote), `*` (a slice, for the slice endpoint), an object in a class-typed position, or an **unquoted token**: exactly one token of the dialect (15.2) among a number (L5, without a unit, a leading `-` allowed), a date (L2), an instant (L1), a period (`1*DIGIT ( "D" / "M" / "Y" )`, L6) and a word (L8, `ALPHA *( ALPHA / DIGIT / "_" )`, `true` and `false` included), and since `spec-0.6.0` a digit-led word (below). So an unquoted token holds ASCII letters, digits and `_`, and `.`, `-` and `:` only where a number, date or instant has them; a string holding anything else (a space or other whitespace, `,`, `(`, `)`, `"`, `-` or `.` between words, `:` after a name, any other punctuation, any non-ASCII character) is quoted (`E_PARSE_URI`). Quotes are optional for a string that needs none, and always allowed: `scripture.example.org/verse(quran, 2, 1, 255).text(uthmani)` is the call `scripture.example.org/verse("quran", "2", 1, 255).text("uthmani")`. A quoted string is a string: in a `number`, `date`, `instant` or `boolean` position it is `E_CANON_TYPE`, as is a token of another kind (a word for a number). A blob argument is a string holding its lexical form. Bodies are unchanged (D37): there a bare lowercase word is always a variable.
- **Integers, years and months** (since `spec-0.7.3`). In an `integer`, `year` or `month` position, an unquoted number token (L5, a leading `-` allowed) or digit and hyphen run (below) is read as that type's lexical form (3.8, 3.9), and fails with that type's code: in an `integer` position `-3` is an integer and `1.5` and `007` are `E_CANON_INTEGER`; in a `year` position `2024` and `0999` are years and `24`, `02024` and `2024-03` are `E_CANON_YEAR`; in a `month` position `2024-03` is a month and `2024-3`, `2024-13` and `2024` are `E_CANON_MONTH`. Any other value there (a quoted string, a word, a date, an instant, a period, a digit-led word) is `E_CANON_TYPE`, as in every position that is not a string's. Nothing that parsed before changes: no earlier type has such positions.
- **Digit-led words** (since `spec-0.6.0`, C3). In a request, an unquoted token may also be a digit-led word: a run that matches `1*DIGIT 1*( ALPHA / DIGIT / "_" )` and contains at least one ALPHA, when the whole token is not a number (L5), a date, an instant or a period token. `2Chr`, `1Cor` and `3John` are digit-led words; `2D` stays a period; `1e3` is a digit-led word too, since the number token has no exponent form. A digit-led word is a value only in a `string` position, a string-typed key included, where it reads as the string it spells: `2D` is `"2D"` and `1e3` is `"1e3"`, so nothing that parsed before changes. Anywhere else it is `E_CANON_TYPE`. The lexer reads the longest run first: a run beginning with a digit and continuing with letters, digits or `_` is a digit-led word, unless the number, date, instant or period lexer accepts the whole run. A run such as `2024-03-15x` is no token of the dialect and is `E_PARSE_URI`. Quoted and unquoted spellings denote one cell: `datumesh.example.org/verse(bible, 2Chr, 1, 1)` is the call `datumesh.example.org/verse("bible", "2Chr", 1, 1)`. This is for requests only: a body is unchanged (D37).
- Checked in this order, first failure reported: the text is a read of literals, then `?asof=` and nothing else (`E_PARSE_URI`; a literal the dialect's lexer refuses has its type's code instead: `E_CANON_NUMBER`, `E_CANON_STRING`, `E_CANON_DATE`, `E_CANON_INSTANT`, and since `spec-0.7.3` in its position's type `E_CANON_INTEGER`, `E_CANON_YEAR` or `E_CANON_MONTH`); `asof` is an instant (`E_CANON_INSTANT`); the callee: an alias the mesh does not have, or a name not bound as of the asof, is `E_NAME_UNBOUND`; a pin with no descriptor known to the mesh, `E_FN_UNAVAILABLE`; the arguments, left to right: a positional one past `order`, or an unknown label, `E_ARG_UNKNOWN`; one bound twice `E_CANON_ARG_DUPLICATE`; then a declared one not bound `E_ARG_MISSING`; then each value, in ascending order of argument names, read by its position's type: a value of the wrong kind `E_CANON_TYPE`, then its lexical form (section 3), then, since `spec-0.5.0`, for a string under a `key_normalisation` (its argument's, 7, or its key's, 16.4), that rule (`E_KEY_NORMALISATION`).
- A pinned call needs the descriptor of its hash, not a binding of its name. In a function body a pinned read is `E_FORMULA_PLACEMENT`: it is a request form only, and a body's reads resolve through bindings (15.5), except the print of `super` in a method body (16.3).
- **Classes** (since `spec-0.5.0`, 16.3, 16.7). A call may read a method of an object, `rates.example.org/fx_pair(EUR, USD).rate(2026-03-16)`, and denotes the cell of the method's function, as its plain call does (`call/class-method`, `call/class-method-plain`). A bare name in the function position resolves through the mesh's alias map (`fx_rate(EUR, GBP)`); a bare word in an argument position is a value, never an alias. **The receiver is read first**, normalisation included: its keys are bound in the order written, each read in full as it is bound (an unknown or duplicate key, then the value's kind, its lexical form and its key's `key_normalisation`), then a key not bound is `E_ARG_MISSING` (for a label in brackets: the class's lookup method, then the label read as its argument, then the lookup's value, 16.7); only then the method's arguments, by the list above: their binding, then a missing one, then each value in ascending order of argument name. So `rates.example.org/fx_pair(EUR, usd).rate(notadate)` and `rates.example.org/fx_pair(eur, USD).rate()` are `E_KEY_NORMALISATION`. An object written in a class-typed position is its key encoding (16.5); an unbound argument with the `asof` default takes the call's `asof`, or the mesh's now (16.7). A label in brackets names an object through its class's `lookup` (`rates.example.org/fx_pair[cable].rate(2026-03-16)`, 16.7), in requests only. A call of a class names one method (`E_PARSE_URI` otherwise); a method the class does not have, the class's `lookup` method called on an object (it takes a label, 16.1; `invalid/call-class-lookup-on-object`), a bare name not in the alias map, a label of a class without `lookup` or a label its lookup has no value for, is `E_NAME_UNBOUND`; a string not canonical under the normalisation of its key or of its function's argument, plain read or method, is `E_KEY_NORMALISATION`, answered `bad_request`. An extension method (a qualified name after the object) that does not take the class keys first, in class order, with their types, is `E_ARG_UNKNOWN`: the object's keys are arguments it does not take there (`invalid/call-class-extension-without-keys`); its own arguments then bind as any call's, `E_ARG_UNKNOWN` and `E_ARG_MISSING` (`invalid/call-class-extension-missing`). A quoted key encoding in a class-typed position is decoded against its class, exactly as an object written there (16.5): a string inside it not canonical under its key's rule is `E_KEY_NORMALISATION` (`invalid/call-class-quoted-key-normalisation`), and key names or types not its class's are `E_CANON_TYPE`.
- **Chains, folded labels, digit runs and literal defaults** (since `spec-0.7.0`, K8, K10, K11, K13). Four rules of requests, each a request-level reading of the rules above:
  - **Chains.** A call may chain its methods: `N(k).m(a).n(b)`, each method after the first called on the key the one before it returned. The method before a link returns a key, `{"type": "string", "classes": [...]}` (16.6); the link is a dispatch over those classes, read as of the call's asof, or the mesh's now (`E_ARG_MISSING` when neither), and the cell of the last method is the answer, with its envelope. A link after a method that returns no key is `E_PARSE_URI`; a link whose cell has no value is that cell's outcome, `not_covered`, not an error; a key outside the classes the method declares is the formula fault `E_FORMULA_DISPATCH_KEY` (15.12). The chain's cells are read as they are: `[apple].successor().price(2026-03-16)` is the price of the successor of the product labelled `apple`, and `resolved` records each link (16.7).
  - **Folded labels.** A request's label, quoted or not, is folded by the mesh before its lookup is read, by the rule `label_fold` (16.4): Unicode default case folding, then NFC, each run of White_Space one U+0020, leading and trailing spaces removed. This is the one repair a request makes, for that rule only: `[  Apple   ]` and `["  Green   APPLE "]` are `apple` and `green apple`. Keys, and every other string, are still refused, never repaired (`E_KEY_NORMALISATION`).
  - **Digit and hyphen runs.** In a `string` position (a string key included), an unquoted token that is a run of ASCII digits and `-`, beginning with a digit, and that no number, date or period lexer accepts as a whole, is that string: `0000320193` and `0000320193-24-000123` need no quotes there, as a key or an argument. In any other position the run keeps the code it had (`E_CANON_NUMBER`, or `E_PARSE_URI` for a run that is no single token such as `1-1`); a run directly after a `-` is a number's, as before. A run with a letter in it is a digit-led word, above.
  - **Literal defaults.** An argument the call leaves out takes its literal default when its declaration has one (7); `resolved` records it as a `default` resolution (16.7). The argument's value is then read as any written value of its type.
  - The checks above apply in their order, and a call's chained and defaulted arguments are checked where they are read: a link's arguments, then the link's cell, then the next link, then the last method's arguments.

A mesh answers a call it cannot parse with `bad_request` and that code; `E_NAME_UNBOUND` with `not_covered` carrying it; `E_FN_UNAVAILABLE` with a plain `not_covered` (the mesh does not serve that function).

*Rationale.* Pinning lets a client ask for exactly the function a receipt cites, and lets a mesh answer any formula vector, whose functions are known by hash. The pin goes after the name in a call, as it reads, and in the URI as a parameter outside the arguments' order, as `asof` does; reserving `fn_hash` as an argument name keeps the two apart without a new syntax.

### 5.9 Scoped evaluation: whatif

Since `spec-0.6.0`. A **whatif** request reads a cell with **overrides**: a cell's value replaced for the read, or members of a stored slice added and removed. Its answer is a **scenario**, the value the cell would have under those overrides. **It is the answer the books would give if the change were really recorded** (provisional; **What an override reaches**, below, which also says where it is not). A scenario is a statement of what-if, not of fact: it is never signed, never stored and never served as a value of the cell.

**Request.** `POST <whatif>` (the mesh document's `whatif` endpoint, 9.6, which has no placeholders and is optional), with a JSON body:

```json
{
  "cell": "<a cell URI's <rest> or a call (5.8), no asof in it>",
  "asof": "<instant, optional; absent = now>",
  "overrides": [
    {"cell": "<rest or call>", "value": {"type": "number", "value": "1.2"}},
    {"slice": "<rest or call of a slice>", "add": [{"cell": "<rest or call>", "value": {"type": "...", "value": "..."}}], "remove": ["<rest or call>"]},
    {"slice": "<rest or call of a slice>", "members": [{"cell": "<rest or call>", "value": {"type": "...", "value": "..."}}]}
  ],
  "solve": {"vary": "<rest or call>", "target": "<rest or call>", "equals": "<number lexical form>", "lo": "<number>", "hi": "<number>"}
}
```

- **`overrides`** is an array of at most 64 overrides. It may be empty only when `solve` is present.
- A **value override** gives a cell and a typed scalar (4.1) of the cell's function's return type (`E_CANON_TYPE` otherwise). Within the scenario the cell answers that value.
- A **slice override** names a stored slice (a slice of a stored function). It adds members, each a cell of the slice with a value, and removes members, each a cell of the slice. A member both added and removed, or a cell that is not in the slice, is `E_SLICE_MEMBER`. The slice only bounds the cells that may be written under it: what the override says of a cell is seen by every read the cell belongs to (provisional, below). A value slice (4.4) itself is not overridden.
- A **members override** (since `spec-0.7.0`, R3) is `{"slice", "members"}`: it replaces the slice's whole member set by the cells given, each a cell of the slice with a value of the function's return type, and the set may be empty. `members` excludes `add` and `remove`: a request that has both is malformed (the caller's error, 5.5), so the mesh answers the request without them, with `E_SLICE_MEMBER`; every cell of `members` must be a member of the slice by its arguments (`E_SLICE_MEMBER` otherwise). The members are sorted by cell id.
- Two overrides of the same cell, or of the same slice, are `E_CANON_ARG_DUPLICATE`, the same value or not.
- A cell of `remove` must be recorded: a member of the slice as stored, as of the scenario's instant (`E_SLICE_MEMBER` otherwise; provisional, stated).
- **Overrides that contradict themselves are refused** (provisional), whichever lists the two sides are written under, and in whichever order: two different values for one cell are `E_CANON_ARG_DUPLICATE`; a cell that is given a value and also removed, or that is given a value and left out of the `members` of a slice it belongs to, is `E_SLICE_MEMBER`. The `vary` cell of `solve` counts as a cell given a value. A cell given the same value under two slices, or by a value override and under a slice, counts once, and a cell removed under two slices is removed once: neither is a contradiction. With several requests under one set of overrides (`cells`, below) the refusal is of them all. When several things are wrong, which one is reported is the mesh's choice. Before, such contradictions were accepted.
- **`solve`** is optional. A mesh MAY refuse it (`bad_request`, `E_WHATIF_UNSUPPORTED`). `vary` is a cell of a `number` function, `target` a `number` cell, `equals` the value that `target` must reach; `lo` and `hi` are the bounds of the search, and both are required.
- **`checks`** (provisional, 16.10) is optional: `true` asks for the checks of the figure, and with `cells` (below) of each of them. They are worked out with the overrides in place, a value found by `solve` included, and stand in the envelope beside `scenario`, not in it.

**What an override reaches** (provisional). Together the overrides say, of each cell they change, what it holds: a value, or nothing.

- **A value**: a cell of a value override, or a member of `add` or of `members`; with `solve`, also the `vary` cell, with the value tried. It holds the value whether or not it is recorded.
- **Nothing**: a cell of `remove`, or a cell of a `members` override's slice that is not among its members. It is as if withdrawn (8.1): read alone it has no value (`E_FORMULA_NOT_COVERED`, 15.12), and nor has a figure that needs it; it is in no list.

**Every read to which the cell belongs sees that**, and not only a read of the slice it was written under: the cell read alone, and every slice of its function that it matches, by its arguments and ranges (15.13). So does whatever is built on them: a `where` (a row whose value changes leaves the rows of its old value and is among those of its new one), a `for_each`, `follow`, `has_value`, `group`, the lookups, and the list of a class's objects (16.1). A cell given a value that is recorded nowhere joins all its lists, also when a value override alone names it. A list of a computed function keeps the cells its `extent` or its lists give it, and those lists follow the overrides.

An override holds at every instant the evaluation reads as of: `asof(c, T)` of a changed cell gives what the override says. `versions(c, from, to)` gives the versions that are recorded, each with the value given when `c` is given one: a cell that is not recorded has none, and a removal takes none away.

**Where a scenario is not what the books would give.** A read of the past (`asof(c, T)`, `versions`), since recorded books keep their history. A value given to a computed cell, which cannot be recorded. Licences: a cell given a value counts under this mesh's own licence, and a recorded one under its publisher's (8.5). The limit of fuel, which the two may reach at different places. And a scenario has no receipt, hash or time.

**Meshes of the older rule.** Until this revision a slice override changed the one slice it named, a removed cell read alone kept its value, and a value for a cell that is not recorded joined no list, so that a changed row could be missing from some of its totals without a word. A mesh that follows the rule above says so in its mesh document, `"whatif_rule": "as_if_recorded"` (9.6). A program that has a scenario worked out by a mesh that does not say it SHOULD tell its user.

**Evaluation.**

- The mesh evaluates `cell` as of `asof` with the overrides in place. It recomputes only what depends on them, and memoises only inside this one request.
- It **writes nothing**: no receipt, no version, no cache entry visible outside the request. An override replaces a cell by a constant, so it can never create a cycle.
- For `solve`, the mesh searches for a value of `vary` within [`lo`, `hi`] for which `target` evaluates to `equals`, within its fuel. Bisection is enough. The algorithm is the mesh's, but the answer must state the value found, and `value` below is the target's value under it. Not found within the bounds or the fuel is `not_covered` with `fault` `E_WHATIF_NO_SOLUTION`.
- **A stop holds in a scenario too** (provisional, 15.12). A scenario whose overrides make a formula stop is `not_covered` with `E_FORMULA_STOP` and `stop`, as the cell itself would be, and overrides that make the check good again give the scenario its value. An override that gives a value to the cell that would stop replaces it, as an override replaces any cell. For `solve`, a value of `vary` under which the target stops is no solution, as for any other fault.

**Answer.** An envelope (5.5) with the outcome `scenario`, HTTP 200, served only at the `whatif` endpoint:

| `outcome` | HTTP status | Required members | Optional members |
|---|---|---|---|
| `scenario` | 200 | `scenario` | `fn_hash`, `resolved`; provisional, `checks` |

`scenario` is an object with exactly these members:

- `cell`: the cell (4.4) requested, with its `fn_hash`;
- `type`, `value`: the scenario's result, as a receipt carries them (8.1);
- `asof`: the instant evaluated as of, the requested one or the mesh's now;
- `overrides`: the request's overrides, canonical. Each value override is `{"cell": <cell 4.4>, "value": <typed scalar>}`; each slice override is `{"slice": <slice 4.4>, "add": [...], "remove": [<cell 4.4>...]}`, with `add` and `remove` each sorted by cell id and present even when empty. The overrides are sorted by their cell or slice id, and a cell given under two slices stands under each (provisional); a members override (since `spec-0.7.0`) is `{"slice": <slice 4.4>, "members": [{"cell": <cell 4.4>, "value": <typed scalar>}, ...]}`, its members sorted by cell id and `members` present even when empty, with no `add` or `remove`;
- `solved`, present exactly when the request had `solve`: `{"vary": <cell 4.4>, "value": <typed scalar, number>}`, the value found. It is also applied: `value` is the target's value under it.

Other outcomes at `whatif`: `not_covered` (a fault, or a name unbound), `unlicensed`, `payment_required`, `rate_limited` and `bad_request` (a parse or override error), and `error`. `ok`, `stale` and `pending` are not answers at `whatif` (`E_ENVELOPE`).

**Never a fact.** A scenario MUST NOT be signed, MUST NOT be stored as a version or receipt, and MUST NOT be served at `/cell`, `/slice` or `/cells`. A client MUST NOT present a scenario's value as the cell's value. A library labels it a scenario.

**The client's check.** A request description gains an optional `overrides` member, the canonical override array above, and, when the request had `solve`, `solve`: the id of the vary cell. (Its `checks`, provisional, is that of 5.5.) With `overrides` present:

- `scenario` is an allowed outcome, and `ok`, `stale` and `pending` are not;
- at step 5 the client checks that `scenario.cell` has the requested cell id; that `scenario.asof` equals the requested `asof` when one was sent; that `scenario.overrides` equals the request's overrides, byte for byte after canonical JSON; and that `solved` is present exactly when `solve` was sent, and that its `vary` has the requested id.

Every failure is `E_ENVELOPE`. Without `overrides`, a `scenario` envelope is `E_ENVELOPE`.

**Several cells under one set of overrides** (provisional). A request may carry **`cells`**, an array of cells written as `cell` is, in place of `cell`. A request with both, with `cells` and `solve`, or with an empty `cells`, is malformed (`bad_request`, `E_SCHEMA`), as is a cell with an asof of its own (its own item's error). A mesh accepts at least 64 cells in one request, and refuses more than it accepts with `E_CANON_LIMIT`.

- **Evaluation.** Every cell is read under the same overrides and as of the same instant: `asof`, or one "now" of the mesh for them all. Each answers the value it would answer alone. What several of them depend on is recomputed once, inside this one request, and nothing is written, as above.
- **Fuel is each cell's own**: here the request of 15.12 is one cell of `cells`. A cell that several depend on is charged to the first that needs it. A cell that is answered alone is therefore answered at any place in the list. A cell that ran out is asked once more after the others, with a new budget, when what all of them have finished is at hand: a large one does not fail only for having been first. So whether a cell is answered within its fuel may depend on the others in the list; its value never does.
- **Answer.** 200 and an array, one item per cell in request order, as a batch's (5.7), each an object with `envelope`, `request`, the text of the cell as it was sent, and `status`, optionally `not_recorded` and `not_recorded_total` (below), and no other member. Items answer independently: a fault, a licence refusal or a name not bound is its own item's. **A refusal of the whole** is one envelope with its own status: an override that cannot be read, a malformed body, a rate limit.
- **The client's check** is the one of 5.7 with the request descriptions above, one for each cell, all with the same `overrides`, `asof` and `checks`: each item's `request` is the text sent, at its place, and the scenarios of one answer state one `asof` (`E_ENVELOPE` for the whole when either fails, and for a 200 to a request of no cell).
- A mesh that does not take `cells` refuses it as an unknown member (`E_SCHEMA`), and a client then asks one cell at a time. A request with `cell` is answered as before.

**The cells that are new** (provisional). A value for a cell that is not recorded adds a row to every list it belongs to, and a key written wrongly does so too. The answer therefore names these cells. A cell is **new** when the overrides give it a value (a value override, a member of `add` or of `members`, or the `vary` cell), its function is recorded, and it has no version with a value as of the scenario's instant: never recorded, not yet, or withdrawn. A computed cell given a value is never new, and a removed cell is not named. A cell of another mesh of which this one cannot tell whether it is recorded there is not named either.

An answer with `cells` names them in each item that has a `scenario`, beside its `envelope`: **`not_recorded`**, an array of canonical calls (5.8, 16.7), each cell once, in the order in which the request gives them (its overrides as written, within a slice override its cells as written, the `vary` cell last), at most ten; and, only when there are more than ten, **`not_recorded_total`**, an integer, the number of them all. Both are absent when no cell is new. **What a reader may not see is not said:** a new cell of a function that the one who asks may not read (`unlicensed`, `payment_required`, 8.5) is neither named nor counted, in `not_recorded_total` and the header too; so they depend on the reader, as `checks` does (16.10). An answer to one `cell` is its envelope, unchanged; the response header `datumesh-not-recorded` gives the number of them all, and is absent when there is none. Neither changes a value, and neither is part of the scenario. They are the mesh's statement: a client checks the form (`E_ENVELOPE` for the whole when it fails), not what they say, and a client that shows the value SHOULD show them with it.

**Codes.** `E_WHATIF_UNSUPPORTED` (a `bad_request`) and `E_WHATIF_NO_SOLUTION` (a `not_covered` fault, 15.11) are of 10.2, marked "whatif". Neither is a verification result, and neither is a code of an `error` envelope (5.5). A request description with overrides that breaks the rules of 5.5 (malformed, the caller's error) is not sent: the rules are those of 5.5's malformed-description paragraph.

*Rationale.* A receipt is the signer's statement about a cell. A what-if is nobody's statement about the cell, so it is never signed, and a client must not read it as the cell's value. An override replaces a cell by a constant, which is why it cannot make a cycle, and why the search over one cell is the only solving the answer states.

## 6. Canonical encoding and hashing

### 6.1 Parsing JSON

Any JSON that is hashed, signed or verified is parsed strictly, as I-JSON (RFC 7493):

- the text is UTF-8 with no byte order mark;
- no member name appears twice in one object (`E_PARSE_DUPLICATE_KEY`). Names are compared after unescaping, so `"a"` and `"a"` are duplicates;
- no string contains a lone surrogate, whether written raw or escaped;
- `NaN`, `Infinity` and numbers outside the IEEE 754 double range are rejected.

- nesting is at most 64 levels: a text with more than 64 `[` and `{` open at once, counted outside strings, is `E_PARSE_JSON`. An implementation that also accepts already-parsed values applies the same limit to them: at most 64 nested arrays and objects.

All other failures are `E_PARSE_JSON`. Failures are reported in this order:
1. byte order mark;
2. invalid UTF-8;
3. nesting deeper than 64, whatever else is wrong with the text;
4. the first, in text order, of a syntax error, `NaN` or `Infinity`, a number that overflows a double, or a duplicate member. A duplicate is detected when its object closes. Underflow is not an error;
5. a lone surrogate.

### 6.2 Canonical bytes

The canonical bytes of a JSON value are its RFC 8785 JSON Canonicalization Scheme (JCS) serialisation, in UTF-8. Datumesh objects contain no JSON numbers: numbers are decimal strings (3.1). JCS number formatting therefore never affects a Datumesh hash. It is implemented anyway, and tested against RFC 8785 Appendix B, so the serialiser is a complete JCS.

### 6.3 Hashes

A hash is SHA-256 over canonical bytes, written as 64 lowercase hex digits (`E_CANON_HEX` otherwise). Datumesh defines these hashes:

| Hash | Over |
|---|---|
| function hash | the function descriptor (section 7) |
| cell id | the cell object (4.4) |
| receipt hash | the receipt without its `sig` member (8.3) |

## 7. Function descriptors, function identity and units

A function descriptor has exactly three members: the function's signature, its code and its declared inputs.

```json
{
  "code": {"body": "amount * rates.example.org/fx_rate(base: base, date: date, quote: quote)\n", "lang": "expr"},
  "inputs": ["rates.example.org/fx_rate"],
  "signature": {
    "args": {
      "amount": {"type": "number", "unit": {"arg": "base"}, "valid": false},
      "base":   {"type": "string", "valid": false},
      "date":   {"type": "date",   "valid": true},
      "quote":  {"type": "string", "valid": false}
    },
    "returns": {"type": "number", "unit": {"arg": "quote"}}
  }
}
```

- `signature.args` maps each argument name to its declaration: `{"type", "valid"}`, or `{"type", "unit", "valid"}` when the type is `number`. `valid: true` marks a valid-time argument, which must be a `date`, `instant` or `string`, or since `spec-0.7.3` a `year` or `month` (`E_CANON_TYPE`; an `integer` is never valid time). A calendar year is a `year` valid-time argument and a calendar month a `month` one; another period such as `2024-Q1` is a `string` valid-time argument whose format the function documents. At most 32 arguments.
- `signature.returns` is the value type: a type name, or `{"type": "number", "unit": …}` when the type is `number`. Since `spec-0.7.3` the bare names `"integer"`, `"year"` and `"month"` are type names here: none takes a unit.
- `signature.order` (optional, since `spec-0.4.0`) is an array listing every argument name exactly once: the order in which positional arguments of a formula read bind (15.5), and in 1.3b the order of a class's key tuple. A list that misses an argument, repeats one or holds any string that is not a declared argument (whatever its form: `"Date"` and `""` too) is `E_CANON_SET`; anything but an array of strings is `E_SCHEMA`. A function with no arguments may have `"order": []`. Formula descriptors always carry it (`E_FORMULA_ORDER`); that, and the other formula rules of 15.6 (`E_FORMULA_NOT_CANONICAL`, `E_FORMULA_INPUTS`), are checked by `define` and by formula evaluators, not by a verifier (10.1 step 7.1).
- An argument declaration may have `extent` (optional, since `spec-0.4.0`): the cells a slice over a computed function enumerates (15.13). It is an array of lexical values of the argument's type, checked value by value in its lexical form (that type's code), then strictly ascending in the type's order (numbers numerically, dates and instants chronologically, strings by code point, not by UTF-16 code unit; `E_CANON_SET`), then at most 4096 (`E_CANON_LIMIT`); it may be empty. Or, for `date` and `number` arguments, and since `spec-0.7.3` `integer`, `year` and `month` arguments, a range `{"hi", "lo"}`: `hi`, then `lo`, each in the type's lexical form (for a number, 3.1's form and then its 128-character limit) and, for a number, an integer (`E_CANON_NUMBER`); then `lo <= hi` (`E_CANON_SET`). A range enumerates every value from `lo` to `hi`: each day, each whole number, each year or each month. Integers are ordered numerically, years and months chronologically. Any extent of a boolean or blob, and a range on a string or instant argument, is `E_CANON_TYPE`, before its values; any other shape is `E_SCHEMA`.
- **Both are optional, and absent they change nothing**: a descriptor without them is byte-identical to its `spec-0.3.0` form, with the same hash. A verifier library of `spec-0.3.0` rejects a descriptor that has either (`E_SCHEMA`); verifiers of `spec-0.4.0` MUST accept them.
- A `string` argument declaration may have `classes` (optional, since `spec-0.5.0`): an array of full class names (16), ascending and unique, at least one (`E_CANON_NAME` for a name, then `E_CANON_SET`; an empty array is `E_CANON_SET`). The argument then holds an object key of one of those classes, encoded as in 16.5; a method call on it dispatches among them (16.6). `classes` on any other type is `E_CANON_TYPE`. Likewise `returns` may be `{"type": "string", "classes": [...]}`: the function returns an object key (16.5); with `classes`, a type other than `string` is `E_CANON_TYPE` and a `unit` `E_CANON_UNIT`, and an empty `classes` is `E_CANON_SET` there too.
- An argument declaration may have `view` (optional, provisional, the class layer), whose only value is `true` (`E_SCHEMA`). It marks an argument that says how the books are looked at, such as the date a balance is taken at, rather than what the figure is of. In a body, a read that leaves out a marked argument of its callee takes the enclosing function's own argument of the same name, when that one is marked too and has the same type, and unit for a number. It is filled in when the function is defined, so the canonical body holds the argument written out and has the hash it would have had. When the enclosing function has no such argument, the read is `E_FORMULA_ARG_MISSING`, as before, unless the argument has a `default`; an argument written out always stands. Nothing is filled when a stored body is evaluated. Inside a formula the fill comes before a `default`; a request has no enclosing function, so there the `default` alone applies. The mark is part of the descriptor and so of the function hash, the argument is part of the cell's address as any argument is, and a descriptor without the mark keeps its hash.
- An argument declaration may have `default` (optional, since `spec-0.5.0`; since `spec-0.7.0`, K13, a literal default). Its value is `"asof"` on a valid-time argument of type `date` or `instant`, or since `spec-0.7.3` `year` or `month`, only (`E_CANON_TYPE`): a read that does not bind the argument binds it to the evaluation asof, `asof()` for an instant, `date_of(asof())` for a date, `year_of(date_of(asof()))` for a year and `month_of(date_of(asof()))` for a month (15.5, 16.7). Since `spec-0.7.0` the value may instead be a **literal default**: a lexical value of its type (section 3), written as a JSON string, so `"default": "1"` for a `number` with unit `1`, `"default": "EUR"` for a `string`, `"default": "true"` for a `boolean`, `"default": "2026-03-16"` for a `date`, and since `spec-0.7.3` `"default": "0"` for an `integer`, `"default": "2024"` for a `year` and `"default": "2024-03"` for a `month`. In the canonical AST an integer's literal default is its number (`num`, with `neg` for a negative one), a year's is its number when it is 1000 or more and `to_year(n)` otherwise, and a month's is `month_of` of its first day (`month_of(2024-03-01)`), each the node a body would write for it (15.8). A literal that is not a valid value of its type, or a JSON value that is not a string, is `E_SCHEMA` at define. A read that does not bind the argument binds it to the literal, and the canonical AST holds the literal, as 16.7 holds `asof()` (15.5), so a body that leaves the argument out and one that writes it have the same AST, body and inputs. The default is part of the descriptor, so it is hashed: a function with a literal default has a hash of its own.
- A `string` argument declaration without `classes` may have `key_normalisation` (optional, since `spec-0.5.0`, D92): one rule of 16.4 other than `none`. **An absent member means `none`**, so each meaning has one spelling: `"none"` written out, or any string that is not a rule of 16.4, is `E_SCHEMA`; the member on any other declaration (another type, or with `classes`) is `E_CANON_TYPE`. The structure is checked first (the check order below), so an unknown rule or `"none"` is `E_SCHEMA` on a declaration of any type, a `number` included, and `E_CANON_TYPE` is for a rule of 16.4 other than `none` on a declaration that may not carry one. (In a class key, 16.1, an unknown rule is `E_CLASS_MEMBER`.) Every read of the function checks the argument's values against the rule, plain or method (16.3, 16.4): in a call (5.8, `E_KEY_NORMALISATION`), a string or key literal in a body at define (`E_FORMULA_KEY`), and a computed value at evaluation (the fault `E_FORMULA_KEY`, 15.12). The methods of a class carry the class's rule on their key arguments (16.2). The member is part of the descriptor, so **adding a rule to an already published function makes a new descriptor, with a new hash**; the descriptor without it keeps its hash and its meaning (`none`).
- `classes`, `default` and `key_normalisation` are optional, and absent they change nothing: no hash of any existing descriptor changes. A verifier library before its `spec-0.5.0` release rejects a descriptor that has any of them (`E_SCHEMA`); verifiers of `spec-0.5.0` MUST accept them, with their checks, which use no new code.
- Since `spec-0.7.0` (K8, K13) the rules a `key_normalisation` may name include `label_fold` (16.4), on a function's `string` argument that is a label; a class key may not carry it (16.1). A literal default, a lexical value (above), is a `string` in the descriptor, valid by 3.5.
- Units are required on numbers and allowed nowhere else. Each of these fails with `E_CANON_UNIT`: a `number` argument without `unit`; `unit` on any other argument (since `spec-0.7.3` an `integer`, `year` or `month` one included: an integer takes no unit, 3.8); `returns` written as the bare name `"number"`; a `returns` object whose type is not `number`, or that has no `unit`; and a unit that is not valid by 7.1. A declaration or `returns` object with a missing `type` or any other member is `E_SCHEMA`.
- **Check order.** A descriptor's structure (`E_SCHEMA`), unit, `order` and `extent` shapes included, is checked over the whole descriptor before any canonical-form rule. Then `code`, `inputs`, each argument in JCS order of names, `order`, and `returns`. Within an argument declaration: `type` (`E_CANON_TYPE`), then `unit`, then `valid`, then (since `spec-0.5.0`) `classes`, `default` and `key_normalisation`, then `extent` (its values in order, then their order, then their count). For `returns`: the type name (`E_CANON_TYPE`), then that an object's type is `number` and that a bare name is not `number`, then the presence of `unit`, then the unit itself (all `E_CANON_UNIT`).
- `code.lang` is a name identifying the language of `code.body`. `stored` means the function is a table of recorded values; by convention its body is empty and it declares no inputs. This convention is not enforced. `formula` is defined in section 15: its body is the printed canonical AST and its `inputs` are derived from it. Other languages are defined by later steps; until then, a body is an opaque text that the evaluator for `lang` interprets.
- `code.body` follows the string rules (3.5), except that TAB and LF are allowed, and its limit is 1 MiB. Line endings are LF.
- `inputs` is the set of fully qualified function names whose cells this function may read. It is an array in ascending order with no duplicates (`E_CANON_SET`). Aliases are not names (`E_CANON_NAME`).

The **function hash** is SHA-256 of the descriptor's canonical bytes. The name is deliberately not part of it: the same code published under two names has one hash. A function name resolves, through the publisher, to its current function hash. Cells and receipts pin the hash, so a receipt always identifies the exact code that produced it, and the units of its numbers.

### 7.1 Units

A unit says what a number means. It is declared in the signature, never in a receipt: the function hash commits to it, and every receipt inherits it through `cell.fn_hash`. `units.md` lists the units and is normative. In a signature, a unit is one of:

- **a literal**: a string listed in `units.md`, or an index unit (`units.md` 2.4), such as `"EUR"`, `"degC"`, `"percent"`, `"1"`, `"pure"`, `"shares"` or `"index:2015=100"`;
- **an argument reference** `{"arg": "<name>"}`: the value of the named argument, which must be an argument of the same signature of type `string`;
- **a rate** `{"of": X, "per": Y}`: units of X per one unit of Y, where X is a currency code from `units.md` or an argument reference, and Y is a currency code, the literal `shares` (since `spec-0.6.2`: `{"of": "USD", "per": "shares"}` is money per share, resolving to `USD/shares`), or an argument reference.

`fx_rate(base, date, quote)` therefore returns `{"type": "number", "unit": {"of": {"arg": "quote"}, "per": {"arg": "base"}}}`. Its cell for base `EUR` and quote `USD` has the unit `USD/EUR`, US dollars per euro.

- A unit string is compared byte for byte and never parsed. `degC` and `°C` differ, and `"USD/EUR"` written as a string is not a unit, because a rate has only the object form (`"USD/shares"` is not one either). A literal not in `units.md` is `E_CANON_UNIT`. Since `spec-0.6.2`, `shares` (a number of shares, as a filing counts them) and `pure` (XBRL's dimensionless unit) are literals; `pure` is a different string from `1`, with the same meaning, so that relays keep the filed spelling.
- For an argument reference, the descriptor check is only that the argument exists and is a `string` (`E_CANON_UNIT`). Its value comes from the cell.
- Any other JSON shape for a unit is `E_SCHEMA`.
- The list grows only through revisions of this specification. A code removed from ISO 4217 stays listed, because receipts that use it stay valid.

**Resolution** is a client convenience; verification (10.1) never resolves units. The unit of one cell's value is found by substituting the cell's argument values into the return unit. A rate is written `<of>/<per>`, with `of` a currency code and `per` a currency code or `shares`. A substituted value for a side of a rate must be one of those. A substituted value for a whole-unit argument reference must be a listed unit or, since `spec-0.6.2`, a rate's resolved form `<of>/<per>`: exactly one `/`, a currency code before it and a currency code or `shares` after it. That is the one place a unit string is split, at its single `/`, and only on resolution; a listed literal that contains `/` (such as `m/s`) is a literal and is not split. Anything else is `E_CANON_UNIT`. A slice marker cannot be substituted (`E_SLICE`). A function that does not return a number has no unit. The resolved string is for display and comparison; it is not hashed, and it cannot be written in a signature as a string. `units.md` section 3 gives the full rules, including the check order: the cell, then the descriptor's hash (`E_FN_HASH_MISMATCH`), then the descriptor, then substitution, where a referenced argument that is unbound is `E_ARG_MISSING`, a slice `E_SLICE`, and of another type `E_ARG_TYPE`.

A verifier never checks a value against its unit, and never converts between units.

### 7.2 Tests for public functions

Since `spec-0.6.0`. Only publicly published functions require tests. A **public mesh** is a mesh that serves functions published to it by parties other than its operator, or publishes its operator's functions for anyone to read. A public mesh MUST refuse to publish a computed function (a formula descriptor) that carries no tests. Its refusal lists what is missing. A private or local mesh never requires tests.

A **test** is a call of the function with an expected result, either a value or a fault code, and with either pinned input cells (at a fixed asof) or supplied input values. Tests are not part of the descriptor or its hash: adding or changing a test never changes the function's identity.

**Testing a stop** (provisional, 15.12). A test may expect `E_FORMULA_STOP` as it may expect any fault. Written `{"fault": "E_FORMULA_STOP"}` it accepts any text; with the member `text`, `{"fault": "E_FORMULA_STOP", "text": "<text>"}`, the text must be that one. A mesh that counts the branches its tests exercise counts a branch that ends in a `stop` as exercised by a test that expects that stop and gets it: otherwise no function with a `stop` could be fully tested. A run that ends in another fault says nothing about the branches it entered.

The format of tests in a bundle, and how a mesh counts and checks them, are the mesh's, not this specification's: the reference mesh is `datumesh-http`. A later revision may standardise them. No verification code is added, and no receipt carries a test: a refusal is a mesh's write-path answer. Since `spec-0.6.1`, the one thing about tests that is public and fixed is the **test cell** of 7.3: a host's own statement, as a cell, that a function does or does not give an expected result.

### 7.3 Test cells: `test_case`

Since `spec-0.6.1` (D107), and in its named form since `spec-0.6.2` (D113). A test cell states, as a cell with a receipt, whether a function gives an expected result. The convention is one function per host, under the host itself, not one per namespace. A host's `test_case` name binds one of two descriptors, one at a time:

```
<host>/test_case(function_hash: string, case: string) -> boolean
<host>/test_case(case: string, function: string, function_hash: string) -> boolean
```

The first is the form of `spec-0.6.1` (descriptor `function/test-case`). The second is the **named form** of `spec-0.6.2` (descriptor `function/test-case-named`): a stored descriptor with the three `string` arguments `case`, `function` and `function_hash` (none is reserved, 2.4) and `returns` `boolean`. On the production mesh the name is `datumesh.com/test_case`; on `mesh-test.datumesh.com` it is `mesh-test.datumesh.com/test_case`. Its name is an ordinary name (2.2) directly under the host.

- **`function_hash`** (both forms) is the 64-lowercase-hex function hash (7) of the function under test: the function, not its name, so a test follows the code and not a binding.
- **`function`** (named form only) is the full name (2.3) of the function under test, as the test's call names it: the callee of `call`, below. The `case` hash does not cover it, so a verifier cannot check it from the hash. It is the signer's statement, like the value. A mesh that publishes a named test cell MUST set it so, and a verifier checks its signature and nothing more.
- **`case` is unchanged** in both forms: the first 16 lowercase hex digits of the SHA-256 of the JCS (6.2) of the test, an object with the members `call`, `expect` and, optionally, `asof` and `inputs`: `call` is the call as a canonical call string (the form of `resolved.call`, 16.7: a qualified callee, every argument labelled, the labels in ascending order); `expect` is a typed scalar (4.1) or an object `{"fault": <code>}` for a fault the call is expected to give (15.11; provisional: with `E_FORMULA_STOP` optionally a member `text`, 7.2); `asof`, when present, is an instant (3.3); `inputs`, when present, is the test's pinned input cells or supplied input values in the form the publishing mesh uses (7.2), and enters the hash as the JSON value it is. Since `spec-0.7.0` (R1, R3), an `inputs` entry for a slice may be `{"members": {<cell>: <typed scalar>, ...}}`, which replaces the slice's whole member set and may be empty, and an entry for a cell may be `{"withdrawn": "<reason>"}`, a cell with no value (8.1). Two tests with different members are two cases. The hash is of the test and not of the host that publishes it (`jcs/test-case-id`).
- **The two forms.** The two-argument form of `spec-0.6.1` stays valid: a host that holds cells of it may keep serving them, and they are counted by `function_hash` alone (16.8). A host that moves to the named form rebinds its `test_case` name to the new descriptor, and its earlier cells stay under their own hash. A host holds one form under its name at a time.
- **The value** is `true` when the function gives the expected result and `false` otherwise, including when the call faults or errors and the test did not expect that.
- **A test cell is signed by its host with no inputs and no `source`**, so its trust is `primary` (5.5), not `computed` (D16; `envelope/test-case-primary`, `invalid/envelope-test-case-computed`). It is a statement of that host and of nobody else, and verifies like every receipt.
- **Anyone may publish `<their host>/test_case` for any function hash, including a function they do not own, in either form.** A `false` cell from a host that does not own the function is an **open counterexample**. It is that host's statement and proves only what its signer states (`receipt/test-case-counterexample`, `envelope/test-case-counterexample`; the named form, `receipt/test-case-named-counterexample`, `envelope/test-case-named-counterexample`); a verifier checks its signature and nothing about the function's publisher.
- **Counting in `describe`.** A mesh's `tests.counterexamples` for a function (16.8) counts the function's own failing or erroring tests that the mesh holds, and the `false` `test_case` cells the mesh holds for it, from any host, each counted once: a two-argument cell by its `function_hash`, and a three-argument cell when both `function_hash` and `function` equal the function's. `tests.count` and `tests.covered` are the mesh's own tests' (7.2). A client cannot check the counts; it reads four integers (16.8).

No verification code is added: a test cell is a stored cell, and a client treats it as any other. Whether a mesh holds, relays or ignores another host's test cells is the mesh's.

## 8. Receipts

### 8.1 Members

A receipt is a JSON object with exactly these members, and `source` (since `spec-0.6.0`) when a stored receipt has one (`E_SCHEMA` for any missing or extra member). Since `spec-0.7.0` a receipt has either `type` and `value`, or `withdrawn` in their place (the table's last row), never both and never neither (`E_SCHEMA`):

| Member | Type | Meaning |
|---|---|---|
| `proto` | string | Always `"datumesh/1"`. |
| `cell` | cell (4.4) | The cell answered. No slice markers. |
| `type` | type name | The value's type. |
| `value` | string or boolean | The value, in the lexical form of `type`. |
| `withdrawn` | string, in place of `type` and `value` | Since `spec-0.7.0` (R1): a withdrawal, the null version. The cell has no value from its `asof` on, and this is why. A non-empty string under the string rules (3.5), with the `summary` limit (`E_CANON_STRING`, `E_CANON_LIMIT`; empty, null or non-string is `E_SCHEMA`). `inputs` is empty: only a stored cell is withdrawn. A withdrawal is hashed, signed and verified as any stored receipt, with the same `trust` rules (5.5). |
| `valid` | argument map | The valid-time arguments of `cell.args`, echoed: same names, same typed scalars. `{}` if the function has none. |
| `asof` | instant | The transaction time this receipt answers as of. |
| `tx` | instant | The transaction time at which `value` was recorded. |
| `issued` | instant | When this receipt was signed. |
| `publisher` | namespace | The namespace that owns the function. Equals `cell.ns`. |
| `computed_by` | key reference | `<host>#<key id>` of the key that signed this receipt. |
| `inputs` | array of input entries | What was read to compute `value`: a receipt hash for each input cell, and since `spec-0.4.0` a slice entry `slice:<slice id>:<members hash>` for each slice (15.13); ascending, no duplicates. Empty for stored cells. |
| `licence` | string | An SPDX licence identifier (`CC-BY-4.0`), an `https://` URL, or since `spec-0.6.2` a `public:<https URL>`, by the grammar below. |
| `summary` | string | One human sentence saying what the value is. Non-empty. String rules apply. |
| `sig` | 128 lowercase hex digits | Ed25519 signature (8.3). |
| `source` | object | Since `spec-0.6.0`, optional: where a publisher's stored value was taken from. Only when `inputs` is empty. The members are below. |

The licence grammar:

```
licence    = spdx-id / https-url / public-url
spdx-id    = ( ALPHA / DIGIT ) *( ALPHA / DIGIT / "." / "+" / "-" )   ; at most 64 characters
https-url  = "https://" 1*%x21-7E                                   ; at most 512 characters
public-url = "public:" https-url                                    ; since spec-0.6.2: at most 512 characters in all
```

A string starting `https://` is a URL, a string starting `public:` is a public licence, and anything else an SPDX identifier. The identifier is not checked against the SPDX list, and the URL is not checked further. Grammar is checked first (`E_CANON_LICENCE`), then length (`E_CANON_LIMIT`).

**The `public:` licence** (since `spec-0.6.2`, D114) is `public:` followed by the https URL of the source's own terms page. It means information the source makes public for anyone to use, including commercially, under the terms at that URL, which impose nothing beyond attribution, no endorsement, or fair-access conditions on retrieval. The whole string, prefix included, keeps the limit of 512 characters. `public:` with no URL, with an `http:` URL, or followed by an SPDX identifier is `E_CANON_LICENCE`; a longer string is `E_CANON_LIMIT`. Its tier is 2 in 8.5.

A receipt carries no unit. The unit of a `number` value is its function's declared return unit, resolved against `cell.args` (7.1); a client gets the descriptor through `cell.fn_hash`. A `blob` value names its content (3.7), which travels separately. Facts that may change after signing, such as staleness, supersession and the mesh's trust label, are never added to a receipt: they belong to the response envelope (5.5).

**`source`** (the members of a receipt's `source`, since `spec-0.6.0`) is an optional member of a stored receipt, through which a publisher says where a value it signs was taken from. Only when `inputs` is empty is `source` present, so a computed receipt has none. It is an object with exactly these members (`E_SCHEMA` for any missing, extra or wrongly typed one):

| Member | Required | Rule |
|---|---|---|
| `name` | yes | The source's DNS name (2.1), for example `ecb.europa.eu`. It is not the host of `cell.ns`: a publisher does not relay itself (`E_SCHEMA`). Not a DNS name is `E_CANON_NAME`. |
| `url` | yes | Where the value was taken from: `https://`, printable ASCII, at most 512 characters, by the licence URL rule (`E_CANON_LICENCE`, then `E_CANON_LIMIT`). |
| `retrieved` | yes | An instant: when the publisher fetched the value (`E_CANON_INSTANT`). |
| `sha256` | no | 64 lowercase hex digits: the SHA-256 of the bytes fetched from `url` (`E_CANON_HEX`). |
| `takeover` | no | An `https://` URL by the same rule: where the source can take over publishing these cells. |

The members are checked in 10.1 step 3, in member order and, within `source`, in the order `name`, `retrieved`, `sha256`, `takeover`, `url`; `retrieved` is checked against `issued` by 8.2. `source` is part of the payload, so it is hashed and signed like every other member (8.3). Verification does not fetch `url`: `source` is the signer's statement about where the value came from. A receipt with `source` whose signer is the host of `cell.ns` has the trust value `relayed` (5.5). A receipt signed before `spec-0.6.0` has no `source`, and its trust stays `primary`.

Example (`vectors/receipt/stored-number.json`):

```json
{
  "asof": "2024-03-16T09:00:00.000000Z",
  "cell": {"args": {"base": {"type": "string", "value": "EUR"}, "date": {"type": "date", "value": "2024-03-15"}, "quote": {"type": "string", "value": "USD"}},
           "fn": "fx_rate", "fn_hash": "…", "ns": "rates.example.org"},
  "computed_by": "rates.example.org#d712b32a2cc5cb7c",
  "inputs": [],
  "issued": "2024-03-16T09:00:00.000000Z",
  "licence": "CC-BY-4.0",
  "proto": "datumesh/1",
  "publisher": "rates.example.org",
  "sig": "…",
  "summary": "1 EUR was worth 1.0892 USD at the 15 March 2024 reference rate.",
  "tx": "2024-03-15T16:00:00.000000Z",
  "type": "number",
  "valid": {"date": {"type": "date", "value": "2024-03-15"}},
  "value": "1.0892"
}
```

**A value is of its function's type** (provisional, the class layer). A mesh MUST NOT record, import or serve as its own a stored value whose `type` is not the declared return type of the function in its cell: it refuses it with `E_RETURN_TYPE`, the code step 7.4 of 10.1 gives, naming the cell, the declared type and the one given. Where the return declares `classes`, the value is the key encoding (16.5) of an object of one of them, by its text and its class's name; anything else is refused with `E_KEY_ENCODING`. That the object exists is not checked. An evaluator that meets a stored value of another type than its function declares, recorded before this rule or received from elsewhere, does not evaluate with it: the evaluation fails with `E_RETURN_TYPE`, and never compares, orders or adds it. That is no fault, so `otherwise` does not catch it: the mesh answers an `error` envelope with `E_RETURN_TYPE`, and so does a read of the stored cell itself. Values of two types are never equal.

### 8.2 Time

- `tx <= asof <= issued` always holds (`E_TIME_ORDER`). Since `spec-0.6.0`, with a `source`, `retrieved` is at or before `issued`: `retrieved <= issued` (`E_TIME_ORDER`).
- For a computed cell, every input receipt (slice members included) has an `asof` at or before the receipt's `asof` (`E_TIME_ORDER`), and, when there is at least one input receipt or such a withdrawal (below), `tx` is the latest `tx` among them, i.e. the moment the computed value became knowable. A verifier checks only that `tx` is not earlier than that (10.1 step 7.5, since `spec-0.7.0`, D125). A receipt whose only inputs are empty slices, or that read nothing, has no input receipt and no `tx` constraint. Input receipts need not share an `asof`: a stored receipt is signed by its publisher at its own `asof`, and nobody else can re-sign it, so inputs published at different times keep different `asof`s.
- Since `spec-0.7.0` (D123), a withdrawal that left a slice member out of a read counts for time as an input does, though it is not an input (`inputs` lists no receipt for it; 15.13). A stored cell of a slice read whose latest version as of the evaluation asof is a withdrawal, and whose cell matches the slice, contributes its `tx` to the latest `tx` above and its `asof` to the asof candidates of rule 2 below. A withdrawal outside the slice's range, or of a cell the read does not match, is no candidate. This holds whether or not the read has other input receipts: a slice whose members were all withdrawn still has such a `tx`. A withdrawn single-cell read has no receipt (15.11), so no `tx` or `asof` is computed for it.
- **For a value slice** (provisional, 15.13) every departure counts in the same way, not only a withdrawal: the version that took a cell out of the rows contributes its `tx` to the latest `tx` and its `asof` to the asof candidates, though no input names it. It counts for time alone, not for the licence (8.5).
- By signing, `computed_by` asserts that each input receipt was the latest version of its cell as of the receipt's `asof`, except an input read at an explicit transaction time `T` (`asof(c, T)`, 15.13), which it asserts answered as of `T`; and that each slice entry's members were exactly the slice's members as of the receipt's `asof` (for a read of a computed function in `for_each`, 15.13, provisional, or of a stored one when every list is a `where`, exactly the cells at the keys of its lists; for a value slice, provisional, exactly the cells with that value). That a stored slice is complete is the signer's statement, like currency: a verifier checks that every listed member belongs to the slice, not that none is missing. Recomputation (10.1 step 7) checks that the value follows deterministically from exactly those inputs, which `inputs` pins by hash. It does not check that they were current: that is the signer's statement, like the value itself.
- **Choosing `asof`** (D33). Two rules, one for each kind of issuer:
  1. A publisher of a stored receipt SHOULD set `asof = tx`.
  2. An issuer of a computed receipt SHOULD set `asof` to the latest of: the `asof`s of its input receipts, slice members included, and the `asof` of each withdrawal that left a slice member out of a read (above, since `spec-0.7.0`); the start of every name binding it relied on (the function names read, transitively, its own name included when it reads itself; the requested cell's own name excluded, since its receipt pins the hash); every `T` of an `asof(c, T)` read and every `to` of a `versions` read; and, for a value that rests on a fault the function caught (`otherwise` over a computed slice with a member without value, 15.12), the latest input `asof` and binding start of the evaluation that faulted, counted the same way (since `spec-0.4.1`; the failed read itself is in no lineage, so without this the receipt would not recompute at its `asof`; provisional: where a member of that slice can stop, 15.12, the same of the evaluation of every member of it, since each was seen not to stop). Where an input was kept across a change of its own inputs (early cutoff), its `asof` counts from where its value is known again. For an asof-dependent function (15.12) it SHOULD instead be the evaluation asof. When every input follows rule 1 and no binding or explicit time is later, this equals the latest input `tx`, so `asof = tx`. A function that reads nothing and is not asof-dependent has `tx = asof = 0001-01-01T00:00:00.000000Z`.

  Rule 2 always satisfies the rule on input `asof`s above, and it is determined by the inputs alone, so each version of a computed cell has exactly one canonical receipt: immutable, cacheable, and served as `ok` for every later requested `asof` until the next version (5.5). That holds even when an input's `asof` is later than its `tx`, as in `receipt/stored-number`. Both rules are SHOULD only: verification does not check them.
- `issued` exists because `asof` can be in the past. A receipt answering "as of 2020", signed today, must be checked against the key valid today, not the key valid in 2020.

### 8.3 Receipt hash and signature

Let `payload` be the canonical bytes (6.2) of the receipt with the `sig` member removed. Then:

- the **receipt hash** is `SHA-256(payload)`, in lowercase hex;
- `sig` is the 64-byte Ed25519 signature (RFC 8032, pure Ed25519, no context, no prehash) of `payload`, in lowercase hex, made with the private key named by `computed_by`.

The signed bytes are exactly the hashed bytes. A receipt hash therefore identifies the signed content, and the signature is not part of the hash. The payload includes `computed_by`, so signing with another key changes the hash. Ed25519 is deterministic: signing the same payload with the same key again gives the same bytes.

### 8.4 Lineage

`inputs` lists receipt hashes and slice entries. Each input receipt must be a cell of a function named in the descriptor's `inputs` (`E_INPUT_UNDECLARED`); so must each slice's function, and each member of a slice must belong to it (`E_SLICE_MEMBER`). Following `inputs` recursively, through manifests, gives the full lineage of a value down to stored cells. A slice entry is one entry for the 4,096 limit whatever its member count.

### 8.5 Licence inheritance

Since `spec-0.4.3`. The `licence` of a **computed** receipt is the strictest among its inputs' licences: the strictest ancestor wins. A stored receipt's licence is its publisher's choice, and this rule does not touch it. The rule binds the mesh that computes and signs; a verifier checks it only if it chooses to, with the entitlement check (10.3), never in verification (10.1).

**The inputs.** The licences that count are those of the receipt's input receipts: the receipt of each receipt hash in `inputs`, and for a slice entry every member receipt of its manifest (15.13). One licence per receipt; several may be the same. They are read from the input receipts as verified, and an input from another mesh counts exactly as a local one: its licence is the one its verified receipt carries. The members of a value slice (4.4, provisional) are the rows that have the value: no other row of the column counts (15.13).

**Rank**, least to most strict:

| Tier | | Licences, in this order |
|---|---|---|
| 1 | public domain | `CC0-1.0`, `PDDL-1.0` |
| 2 | public information | `public:<https URL>` (8.1): information the source makes public for anyone to use, under the terms at that URL. Several different ones are compared byte for byte, and the greatest is the one kept. |
| 3 | attribution | `MIT`, `Apache-2.0`, `CC-BY-4.0`, `OGL-UK-3.0` |
| 4 | share-alike | `CC-BY-SA-4.0`, `ODbL-1.0` |
| 5 | **restricted** | every other licence: any `https://` URL, and any SPDX identifier not listed above, for example `CC-BY-NC-4.0` |

The rule is defined for licences by 8.1, a full function name (2.3) and an instant (3.3). An implementation checks its arguments first and reports the first failure, with that rule's codes: each input licence in order (`E_CANON_LICENCE`, then `E_CANON_LIMIT`), `fn`, `issued`, then the mesh's own licence; so `MIT License` (with a space) is rejected, not taken as a restricted licence (since `spec-0.5.0`, stated; `invalid/licence-malformed-licence`). D is taken as a key document gives it (9.2): a `licence` vector gives it directly (11).

Tiers 1 to 4 are the **open** licences, so a `public:` input never needs a declaration: it inherits without a declaration, as the other open licences do (step 5). Licences are compared byte for byte, as 8.1 reads them (it does not check identifiers against the SPDX list): `cc0-1.0` is not `CC0-1.0`, so it is restricted.

**The rule.** Let L be the input licences, `fn` the function's full name (`cell.ns + "/" + cell.fn`), and D the declarations of the function's publisher (9.2), from the key document of the host of `cell.ns`, even when `computed_by` names another host: a mesh computing another publisher's function relies on that publisher's declarations. The licence of a receipt to be issued at `issued` is decided in this order; each outcome has a name, which the entitlement check (10.3) reports:

1. **No inputs.** L is empty (the function read nothing, a constant, or only empty slices): the mesh's own licence, as before (`no_inputs`).
2. **Share-alike with anything it cannot be carried with.** L holds a share-alike licence (tier 4) together with a different share-alike licence, or together with any restricted licence: the mesh refuses (`share_alike_conflict`), whether or not that restricted licence is declared. A share-alike licence requires the result to carry it; another share-alike licence requires the result to carry that one instead, and a restricted licence forbids it; no single licence satisfies both. Because this step comes first, `share_alike_conflict` is reported in preference to `restricted_conflict`, `not_declared` and `declaration_not_open`. (Revised in `spec-0.4.3`, D75: before, a declared restricted licence won over share-alike ones too.)
3. **Two restricted licences.** L holds two or more different restricted licences: the mesh refuses (`restricted_conflict`), because a receipt carries one licence (D20).
4. **One restricted licence** r, once or more, with or without the open licences of tiers 1 to 3, public information included (step 2 has refused any share-alike one): the mesh computes only if the publisher has **declared** r for `fn`, that is, D has an entry for `fn` whose `licence` is exactly r and which is open at `issued` (`valid_from <= issued`, and `issued < valid_to` when `valid_to` is present, as a key's window in 9.5). Then the result's licence is r, which wins over every open licence in L, public information included (`declared`). With no entry for `fn` naming r, the mesh refuses (`not_declared`); with such entries but none open at `issued`, it refuses (`declaration_not_open`).
5. **Open inputs only.** The result takes the highest tier present in L, and of the identifiers of that tier present in L the one listed last above (`open`): the order runs from least to most demanding, so `CC-BY-4.0` with `MIT` gives `CC-BY-4.0`, and `CC0-1.0` with `PDDL-1.0` gives `PDDL-1.0`. In tier 4 that is the one share-alike identifier L holds, since step 2 has refused two. In tier 2, of the different `public:` licences in L the one greatest in byte order is the result, since `spec-0.6.2`: `public:https://www.sec.gov/privacy` over `public:https://home.treasury.gov/…`. The result carries one licence; the other sources' terms stay in the lineage, in the input receipts. So SEC facts and Treasury facts give the SEC's `public:` licence, and SEC facts with a `CC-BY-4.0` input give `CC-BY-4.0`. A `public:` licence is open, not share-alike, so step 2 does not see it: share-alike with `public:` gives the share-alike licence.

**Refusal.** A mesh that may not compute a cell under this rule answers `unlicensed` (403, 5.5), with no new code, and signs nothing. A cell that would read it cannot be computed either, and is answered the same way. The same holds for a value the mesh holds already (provisional): it answers with a computed receipt only while that receipt, and every computed receipt under a restricted licence in its lineage, is entitled as 10.3 judges it, each at its own `issued`; so an entry closed since (9.2) changes nothing for what was issued while it was open. To give a held receipt for other inputs than those it was last found to rest on, because the value came out equal, is a new statement (provisional): a mesh does so only when this rule, applied to the licences of the inputs as they are now, allows a receipt issued now, and otherwise answers `unlicensed`. A figure whose inputs have not changed since then is given as before.

**Declarations** (9.2) are where a publisher relaxes the rule for its own functions' inputs (the decision log: "a publisher may relax for its own inputs via aggregation or allowlist rules"). In this revision a declaration permits one thing: computing the declared function over inputs under the declared restricted licence, the result carrying that licence. Later revisions may widen what a declaration permits, for example with aggregation or allowlist rules under which the result carries another licence.

The `licence` vectors (section 11) give the result for every tier and mix.

## 9. Keys

### 9.1 Key id

A key is an Ed25519 public key: 32 bytes, written as 64 lowercase hex digits. Its **key id** is the first 16 hex digits of SHA-256 over the 32 raw bytes. A key reference is `<host>#<key id>`, e.g. `rates.example.org#d712b32a2cc5cb7c`. The host is a DNS name (2.1), and keys for every namespace under a host are published by that host. A reference without `#`, or with an invalid host, is `E_CANON_NAME`; the text after the first `#` must be 16 lowercase hex digits (`E_CANON_HEX`).

### 9.2 HTTPS key document

`https://<host>/.well-known/datumesh.json`:

```json
{
  "host": "rates.example.org",
  "keys": [
    {"alg": "ed25519", "id": "d712b32a2cc5cb7c", "public": "843baeb2…", "valid_from": "2020-01-01T00:00:00.000000Z", "valid_to": "2024-06-01T00:00:00.000000Z"},
    {"alg": "ed25519", "id": "d9a2df65559c4444", "public": "3ecf7b3f…", "valid_from": "2024-06-01T00:00:00.000000Z"}
  ],
  "proto": "datumesh/1"
}
```

- The document has `host`, `keys`, `proto`, and optionally `declarations` (since `spec-0.4.3`, below); any other member is rejected. `proto` is `"datumesh/1"`. Each key has exactly `alg` (`"ed25519"`), `id`, `public`, `valid_from` and optionally `valid_to`, all strings.
- `host` equals the host it was fetched from.
- `keys` holds 1 to 64 entries. `id` MUST equal the key id of `public`, and no two keys share an `id` (and so no two share a `public`). A `public` that is not a valid curve point is not a document error: signatures made with it fail in step 6.
- `valid_to` is optional (absent: open-ended). When present it is later than `valid_from`.
- No redirects are followed.

**Declarations** (since `spec-0.4.3`). The optional `declarations` member says which restricted licences a publisher permits as inputs of its own functions (8.5):

```json
"declarations": {
  "rates.example.org/cross_rate": [
    {"licence": "https://rates.example.org/licences/restricted", "valid_from": "2020-01-01T00:00:00.000000Z", "valid_to": "2024-06-01T00:00:00.000000Z"},
    {"licence": "https://rates.example.org/licences/restricted", "valid_from": "2025-01-01T00:00:00.000000Z"}
  ]
}
```

- `declarations` is an object of 1 to 64 members (`{}` is rejected). Each name is a full function name (2.3) under the document's own `host`: its namespace's host is `host` exactly, so a name under another host, a subdomain of `host` included, is rejected.
- Each value is an array of 1 to 16 entries. An empty array declares nothing and is rejected.
- An entry has exactly `licence` (by the grammar and limits of 8.1), `valid_from` (an instant) and optionally `valid_to` (an instant later than `valid_from`), all strings, exactly as keys are dated. Absent `valid_to`, the entry is open-ended. Several entries may name one licence, such as a declaration closed and later made again.
- An entry permits its function to be computed over inputs under its `licence` while it is open (8.5). The engine uses the entries open at a receipt's `issued`, and so does the entitlement check (10.3).
- **Entries are never removed, only closed** with `valid_to`. A publisher SHOULD keep every entry it has published, as it keeps its keys (9.5), so that a receipt issued while an entry was open can still be checked; to withdraw a declaration it sets `valid_to`. This is the publisher's obligation: the document check cannot see history.
- Declarations change nothing in verification (section 10): a document with them verifies every receipt exactly as the same document without them (`receipt/keydoc-declarations`). A verifier of `spec-0.4.2` or earlier rejects a document that has them (`E_KEY_DOC`), and with it every receipt of that host (section 14, `spec-0.4.3`).

A document that breaks any of these rules is rejected whole (`E_KEY_DOC`): a malformed name, licence, instant or entry, a name under another host, and the limits exceeded included.

### 9.3 Resolution

The HTTPS document of 9.2 is the only way keys are published. A verifier resolves the keys of a host with one `GET https://<host>/.well-known/datumesh.json`:

- **200** with a document satisfying 9.2: those are the host's keys.
- **200** with a document that does not satisfy 9.2, or with no document: `E_KEY_DOC`.
- **Anything else** is `E_KEY_UNAVAILABLE`. That includes 404 and every other status, any redirect, and any network, DNS-resolution, TLS or timeout failure. There is no fallback.

The status is the integer HTTP status code of the response. A library that takes a response as input instead of fetching it (9.4) treats any status other than the integer 200 as "anything else": a non-integer status, such as the string `"200"`, or no status at all, is `E_KEY_UNAVAILABLE`.

A host that serves no document publishes no keys, and its receipts cannot be verified.

Keys are resolved only for hosts that are DNS names (2.1). A client does not fetch for any other host; it has no keys (`E_KEY_UNAVAILABLE`). A response offered for such a host cannot satisfy 9.2, whose `host` must be a DNS name, so interpreting it gives `E_KEY_DOC`.

A client SHOULD bound retrieval, for example to 10 seconds and 256 KiB. A retrieval it abandons is `E_KEY_UNAVAILABLE`, like any other failure.

*Rationale.* HTTPS is authenticated by the Web PKI, so one authenticated path is simpler and stronger than two paths with a precedence rule. A 404 is not treated differently from an outage, because a verifier cannot tell a host that never published keys from one whose document is temporarily missing, and either way it has no keys to check against.

### 9.4 Retrieval is separate from verification

Resolution needs the network; verification (section 10) does not. A verifier library SHOULD take keys as an input to verification rather than fetch them itself, and SHOULD offer fetching as a separate, explicit operation that reports `E_KEY_UNAVAILABLE` or `E_KEY_DOC` as above.

### 9.5 Rotation

A host publishes all keys still needed to verify receipts it has issued, each with its window. A key is usable for a receipt when `valid_from <= issued` and, if `valid_to` is present, `issued < valid_to` (`E_KEY_NOT_VALID`). To rotate a key, add the new key with a `valid_from`, then set the old key's `valid_to` to that time. To revoke a compromised key, set its `valid_to` to the time of compromise. Receipts issued after that time stop verifying, and earlier ones still verify.

### 9.6 Mesh document

Since `spec-0.4.1`, a mesh describes its endpoints at `https://<host>/.well-known/datumesh-mesh.json`:

```json
{
  "bindings": "https://mesh.example.org/bindings",
  "endpoints": {
    "blob": "https://mesh.example.org/blob/{sha256}",
    "cell": "https://mesh.example.org/cell/{cell}",
    "cells": "https://mesh.example.org/cells",
    "descriptor": "https://mesh.example.org/descriptor/{hash}",
    "explain": "https://mesh.example.org/explain/{cell}",
    "find": "https://mesh.example.org/find",
    "jobs": "https://mesh.example.org/jobs/{job}",
    "manifest": "https://mesh.example.org/manifest/{slice_id}/{members_hash}",
    "receipt": "https://mesh.example.org/receipt/{hash}",
    "slice": "https://mesh.example.org/slice/{cell}",
    "verify": "https://mesh.example.org/verify"
  },
  "host": "mesh.example.org",
  "proto": "datumesh/1"
}
```

- `host`: the host it was fetched from. `proto`: `"datumesh/1"`, as in the key document.
- `bindings`: the URL of the bindings resource (9.7).
- `whatif_rule` (optional; provisional), beside `host`: `"as_if_recorded"` says that what an override of a what-if says of a cell is seen by every list the cell belongs to (5.9). Absent, or with any other value, the mesh follows the older rule. It is never a reason to refuse the document.
- `endpoints`: an object of endpoint templates. Each is a URL by the licence URL rule (`https://` followed by printable ASCII, at most 512 characters) on this host, with exactly the placeholders listed, each once. Every `{` and `}` in a template belongs to one of its placeholders: a lone `}` (or `{`), `{}`, an unlisted name such as `{Cell}`, or a listed one twice is `E_MESH_DOC`:

| Endpoint | Placeholders | Required | What it serves |
|---|---|---|---|
| `cell` | `{cell}` | yes | The envelope of a cell (5.5); `{cell}` is the `<rest>` of 5.3. |
| `cells` | none | no | A batch of `cell` requests (5.7). |
| `slice` | `{cell}` | no | A slice's members as of an asof, in pages (5.6); `{cell}` is the `<rest>` of a slice's cell URI. |
| `receipt` | `{hash}` | yes | A receipt by its hash (8.3). |
| `descriptor` | `{hash}` | yes | A descriptor by its `fn_hash`. |
| `manifest` | `{slice_id}`, `{members_hash}` | yes | A slice manifest (15.13). |
| `blob` | `{sha256}` | no | Blob content (3.7). |
| `explain` | `{cell}` | no | A human-readable account of a cell's lineage. |
| `verify` | none | no | Verification as a service. |
| `jobs` | `{job}` | yes | A job (5.5); a `pending` envelope's `poll` is this template with its `job`. |
| `find` | none | no | Search. Since `spec-0.6.1` each result names its `publisher`, the host of the function's namespace (2.3), and, for a relayed function, its `source`, the domain the values come from, as two separate members: a domain inside a name is never the publisher (16.8). The rest of a result is the mesh's. |

Since `spec-0.7.0` (C2, 16.8) a `find` result may carry `facets`, the catalogue entry's facets, when it has them; a result without them is as valid as before. Since `spec-0.7.1` (16.8, D127) a result of a name the mesh lists from another mesh carries `listed`, `mesh`, `publisher` and `last_seen`, and a client ignores the members of a result it does not know.
| `versions` | `{cell}` | no | The versions of a stored cell (9.8). Since `spec-0.4.2`. |
| `describe` | `{id}` | no | A describe answer (16.8): `{id}` is a class name, a cell id, an object id or a short id. Since `spec-0.5.0`. |
| `whatif` | none | no | A read with overrides, a scenario (5.9); provisional: several cells under the same overrides (`cells`). Since `spec-0.6.0`. |

**A URL is on this host** when it begins `https://<host>/`, with `host` exactly as fetched: a port (even `:443`), userinfo, a query or fragment right after the host, or no `/` after it fails (`https://<host>/` alone is on the host). The same rule holds for `bindings`, which is a URL, not a template: its `{` and `}` are not checked.

**Loopback URLs** (since `spec-0.5.0`, the user's decision B3 b, verbatim): "for an unrooted host (a name under .invalid), mesh-document URLs and poll may be http:// on a loopback address only (127.0.0.1, [::1], localhost); rooted hosts stay https-only".

- For an unrooted host (2.5), each URL of the mesh document, `bindings` included, is on the host as above or is a **loopback URL**: `http://`, then exactly `127.0.0.1`, `[::1]` or `localhost` (lowercase, no other spelling of either address), then optionally `:` and a port, 1 to 65535 written without leading zeros, then `/` and printable ASCII; at most 512 characters in all. Its **origin** is the text before that `/`.
- **One origin.** Every URL of one mesh document has the same origin: all on `https://<host>`, or all on one loopback origin, the same name and port (`invalid/mesh-unrooted-two-loopback-origins`, `invalid/mesh-unrooted-https-and-loopback`), as today they must all be on the host.
- A rooted host stays https-only: a loopback URL in its mesh document is `E_MESH_DOC` (`invalid/mesh-rooted-http-loopback`), and so is `http://` on any other address, for any host (`invalid/mesh-unrooted-http-not-loopback`).
- The same rule holds for a `pending` envelope's `poll` (5.5) and a slice page's `next` (5.6) answering a request to an unrooted mesh, and so for the versions endpoint's `next` (9.8). It never applies to the key document: an unrooted host's key document stays supplied out of band (2.5), and a rooted host's is fetched at `https://<host>/.well-known/datumesh.json` as before (9.3).

**Unknown members are ignored**, at the top level and in `endpoints`, and are not checked. Unknown endpoints are not checked either: not their form, not their host, not their braces; a member this section defines is checked by its rule. That is the room for extension: a later revision adds members, and a client of this one passes over them. Only this section defines members; a mesh SHOULD prefix private ones `x_`.

**Cross-mesh resolution.** A mesh or client that will send requests to another mesh, for example to read an input from it, resolves that host first: it fetches the key document (9.2) and the mesh document, and accepts the host only when both pass, in this order:

1. Retrieve the key document as in 9.3: anything but the integer status 200 is `E_KEY_UNAVAILABLE`, and a 200 response without a body is `E_KEY_DOC`, here at step 1, before the mesh document is retrieved.
2. Retrieve the mesh document: anything but the integer status 200 with a body, 404 included, is `E_MESH_DOC`.
3. Parse both as strict JSON (6.1): a key document that does not parse is `E_KEY_DOC`; a mesh document that does not parse, or is not an object, is `E_MESH_DOC`.
4. **The two documents describe the same mesh** (`E_MESH_DOC`): the mesh document's `host` equals the host fetched and its `proto` is `"datumesh/1"`; and the key document's `host` and `proto`, each where it is a string, equal the host fetched and `"datumesh/1"`. A key document that names another host or another protocol fails here, as `E_MESH_DOC`, not later as `E_KEY_DOC`. The key document's side is compared only for a member that is a string in an object: a key document that is valid JSON but is not an object, or that has no `host` or `proto` or a non-string one, has nothing to compare there, and fails at step 5 as `E_KEY_DOC`, its own failure.
5. Check the key document by 9.2 (`E_KEY_DOC`).
6. Check the mesh document's members: `bindings`, then `endpoints` (an object holding every required endpoint), then each known endpoint in ascending name order, by the rules above (`E_MESH_DOC`).

Unknown members are dropped from the result. A host that fails is not used for anything: none of its endpoints are called. A mesh or resolver that gets no HTTP response from the host at all (offline, network, DNS, TLS, timeout, a refused connection) answers its own client `error` with `E_FOREIGN_UNAVAILABLE` and the matching `detail` (5.5, since `spec-0.4.3`).

**A stop that another mesh answers is a stop here** (provisional, 15.12). A mesh or resolver that reads a computed cell of another mesh, and is answered `not_covered` with `E_FORMULA_STOP`, has read a cell that stopped: a formula here that reads it has stopped too, and answers `E_FORMULA_STOP` with the same `text`, as the other mesh gave it, and with its `cell` when it gave one and the reader may receive that cell (5.5). It MUST NOT take the answer for a missing input, a cell not covered or a failure to reach the mesh, and it does not give an earlier receipt of that cell in its place. As with every answer that is not a receipt, this is the other mesh's statement and is not signed (12): it is asked again as a current answer is, and a mesh that holds what the cell rests on may evaluate the cell itself. Whether a function of another mesh **can stop** follows from its descriptor and from those it reads; where they are not all known, it is taken as one that can (15.12, with the one exception).

Since `spec-0.5.0`, an unrooted host's mesh document is supplied out of band, as its key document is (2.5): `https://<host>/.well-known/datumesh-mesh.json` never resolves for it, and neither document is fetched over loopback. Steps 3 to 6 apply to the supplied documents as to fetched ones.

**A verifier never needs the mesh document.** Verification (section 10) uses keys only, and step 5 of 10.1 resolves them from the key document alone; `E_MESH_DOC` is a resolution code, never a verification result. A host with a key document and no mesh document still issues verifiable receipts; it only cannot be resolved across meshes. The key document of 9.2 gains no mesh members: it has `host`, `keys` and `proto`, and since `spec-0.4.3` optionally `declarations` (9.2), which step 5 checks with the rest (`mesh/keydoc-declarations`).

*Rationale.* A separate document leaves the key document, which every verifier reads, exactly as it was. Requiring the two to agree on `host` and `proto` keeps one host from describing another's endpoints and keeps a mesh from being read under two protocols. Endpoints on the same host only, because TLS authenticates the host, and that is all a client knows of an unsigned document.

### 9.7 Bindings

The bindings resource tells which function a name denotes, as of an instant. `GET <bindings>?name=<name>&asof=<instant>`, with each value percent-encoded as in 5.1 and `asof` optional (absent: now), returns `application/json`:

```json
{
  "asof": "2026-05-01T00:00:00.000000Z",
  "bindings": {
    "calc.example.net/convert": {"fn_hash": "…64 hex digits…", "since": "2024-01-01T00:00:00.000000Z"}
  }
}
```

- `asof`: the instant answered for (the request's, or the mesh's now).
- `bindings`: an object whose single member is the requested name (2.2), with `fn_hash`, the hash of the descriptor it is bound to as of `asof`, and `since`, the start of that binding, an instant at or before `asof`. A name unbound as of `asof` is answered with an empty `bindings` object.
- Repeating `name` asks for several names; `bindings` then has one member per name bound. Unknown members are ignored, as in 9.6.
- Since `spec-0.5.0` a class name is answered with `class_hash` in place of `fn_hash` (16.1). Binding a class name `N` binds, from the same instant, each method name `N/m` of its flattened descriptor to the method's function hash (16.3).

Like an envelope, this answer is the mesh's statement, unsigned. A computed receipt's `fn_hash` is what verification checks (10.1 step 7.1); the bindings resource is how a mesh finds the descriptor to evaluate, and `since` is the binding start that 8.2 counts among a computed receipt's `asof` candidates.

**No backdating** (since `spec-0.6.0`). A mesh MUST refuse to record a binding whose start is earlier than its own clock at the moment of the write. The same applies to a declaration's `valid_from`, or its `valid_to`, earlier than that clock (9.2). An absent start means the write instant. Future starts are allowed. The reason is 5.5: an answer for a past asof is immutable, and a backdated start would change an answer already given, which a store could not show afterwards. The only exception: a mesh MAY record past starts when it imports the history of a namespace it does not otherwise publish under, for example test vectors, or a namespace with no binding on this mesh. It SHOULD log the import. A mesh refuses with its write path's own error: this is a mesh-side rule, with no verifier change and no new code. It does not cover stored receipts' `tx` (a publisher's records) or backdated corrections (5.5, D31), which are not bindings and are not refused.

**Closing a name** (since `spec-0.7.0`, D124). A publisher may **close** a bound name. Its binding ends at the mesh's clock at the write: the rule above applies, so a close is not backdated, and a future end is allowed, as a future start is. From that instant the name is unbound: `bindings` answers it with an empty `bindings` object, a read of it is `not_covered` with `E_NAME_UNBOUND`, and `describe` and `find` do not list it. Before that instant every answer is unchanged, and every receipt still verifies. Closing a class closes the class name and every `N/m` its binding bound. A closed name may be bound again later; that is a new binding with its own `since`. The write is a publish line `{"close": "<full name>"}`, or a bundle's member `"close"` (a list of full names) under the namespace's key; an unbound name cannot be closed (`E_NAME_UNBOUND`). Closing records the end and keeps the old binding in the history: it is never a deletion.

### 9.8 Versions

Since `spec-0.4.2`. The optional `versions` endpoint lists the versions of a stored cell a mesh holds, so that another mesh can import a cell's history without one request per version. `GET <versions with {cell}>`, where `{cell}` is the `<rest>` of the cell's URI (5.3) without `asof`, optionally followed by `?from=<instant>&to=<instant>` (each optional, inclusive bounds on `tx`), returns `application/json` (`schemas/versions.schema.json`):

```json
{
  "cell": {"args": {...}, "fn": "fx_rate", "fn_hash": "…", "ns": "rates.example.org"},
  "versions": [
    {"asof": "2024-03-15T16:00:00.000000Z", "receipt": "…64 hex digits…", "tx": "2024-03-15T16:00:00.000000Z"}
  ],
  "next": "https://mesh.example.org/versions/…"
}
```

- `cell`: the cell (4.4), its name resolved as of now (or pinned by `fn_hash=`).
- `versions`: one entry per receipt the mesh holds for the cell: its `tx`, `asof` and receipt hash (8.3), ascending by `tx`, then by receipt hash. An empty array when there is none.
- `next`: as in 5.6, absent on the last page.

The answer is unsigned, like an envelope. An importer fetches each receipt at the `receipt` endpoint and verifies it on its own terms (10.1), checking that its cell is the listed cell; the list itself states only what this mesh holds. A name unbound is `not_covered` with `E_NAME_UNBOUND`, and since `spec-0.7.1` a listed name `not_covered` with `E_LISTED_ELSEWHERE` (5.5); any other failure an envelope of 5.5.

### 9.9 Suspension

Since `spec-0.5.0`. A mesh may suspend a namespace whose host's key document cannot be validated. How often a mesh validates, and after how many failures it suspends, are the mesh's policy.

- **Suspension blocks writes** under that namespace: `put_version`, accepting a stored receipt signed by that host, `bind_name` and `define`. A mesh refuses them with `E_NAMESPACE_SUSPENDED` (10.2).
- **It never blocks** reads, verification, serving existing receipts (those the mesh already holds, as `ok` or `stale` envelopes, 5.5), or the key document itself. A suspended namespace's receipts verify exactly as before, by section 10 and its key document.
- `E_NAMESPACE_SUSPENDED` is a write refusal, never a verification result. Write and define answer formats are a later step: until then a refused write has no outcome or HTTP status of its own.
- **A refused cross-mesh import.** A mesh that answers a read by importing the cell from another mesh, and does not import it because the source namespace is suspended, answers `not_covered` with `E_NAMESPACE_SUSPENDED` in its `error` member (5.5), as it carries `E_NAME_UNBOUND`: the mesh has no receipt for the cell, by policy, not by failure, and a client may ask another mesh (`envelope/not-covered-namespace-suspended`). The code is never that of an `error` envelope (`invalid/envelope-namespace-suspended-in-error`) and never of any other outcome. Receipts the mesh already holds are served as before.

### 9.10 Hosts of plain files

**Provisional** (since `spec-0.7.2`, D134): this layout is a draft until receipts are packed into pages; a writer and a reader may use it, but it will change, and no client may treat it as final.

Since `spec-0.7.1` (D129 to D131). A **host of plain files** (a files host) publishes signed cells from a folder that any web server serves at the host: a static host, object storage behind a CDN, or a web server with a directory. It runs no mesh program and holds no database. A static host serves a file at a path. It cannot read a query string, answer as of an instant, compute, or page by a cursor, so it cannot serve `cell`, `slice`, `versions`, `explain` or `describe` as 9.6 specifies them. It serves instead:

- the key document (9.2), exactly as a mesh does;
- **content-addressed files**: a receipt by its hash, a descriptor by its `fn_hash`, a manifest by its ids, a blob by its SHA-256. They never change once written;
- **index files** in place of the query endpoints: a name's bindings, a cell's versions, a function's members, and the publisher's catalogue.

The reader does the rest itself, with rules this specification already gives a mesh: it picks the version as of an instant, binds it to its request and verifies the receipt by section 10. (The reference command that writes such a folder is `datumesh publish --to-folder <dir>`; the command is not part of this specification.)

**The files document.** A files host describes its files at `https://<host>/.well-known/datumesh-files.json` (`schemas/files-document.schema.json`), beside the mesh document and not inside it; 9.6 is unchanged.

```json
{
  "files": {
    "bindings": "https://files.example.net/bindings/{name}.json",
    "catalog": "https://files.example.net/catalog.json",
    "descriptor": "https://files.example.net/descriptors/{hash}.json",
    "members": "https://files.example.net/members/{name}.json",
    "receipt": "https://files.example.net/receipts/{hash}.json",
    "versions": "https://files.example.net/versions/{cell_id}.json"
  },
  "host": "files.example.net",
  "proto": "datumesh/1"
}
```

- `host`: the host it was fetched from. `proto`: `"datumesh/1"`, as in the key document.
- `files`: an object of URL templates, each by 9.6's rules for an endpoint: a URL on this host (9.6), or, for an unrooted host (2.5), a loopback URL, every URL of the document on one origin; with exactly the placeholders listed, each once, and every `{` and `}` belonging to one of them:

| Member | Placeholders | Required | What it serves |
|---|---|---|---|
| `receipt` | `{hash}` | yes | A receipt (8.3) by its hash, as a mesh's `receipt` endpoint does. |
| `descriptor` | `{hash}` | yes | A descriptor by its `fn_hash`. |
| `bindings` | `{name}` | yes | The bindings file of a name (below). |
| `versions` | `{cell_id}` | yes | The versions file of a stored cell, its first page (below). |
| `members` | `{name}` | no | The members file of a function, its first page (below), in place of slices. |
| `manifest` | `{slice_id}`, `{members_hash}` | no | A slice manifest (15.13), when a published receipt has one in its lineage. |
| `blob` | `{sha256}` | no | Blob content (3.7). |
| `catalog` | none | no | The publisher's catalogue (below). |

- `{name}` is the full function name (2.3) as written, each `/` kept, so that it maps to a folder path: `https://files.example.net/bindings/files.example.net/fx_rate.json`. `{cell_id}` is a cell id (4.4), 64 lowercase hex digits. `{hash}`, `{sha256}`, `{slice_id}` and `{members_hash}` are as at a mesh's endpoints.
- **Unknown members are ignored**, at the top level and in `files`, and are not checked, as in 9.6; a publisher SHOULD prefix private ones `x_`.

**Resolution.** A client resolves a files host as 9.6 resolves a mesh, with the files document in place of the mesh document and `E_FILES_DOC` in place of `E_MESH_DOC`, in this order:

1. Retrieve the key document as in 9.3: anything but the integer status 200 is `E_KEY_UNAVAILABLE`, and a 200 response without a body `E_KEY_DOC`.
2. Retrieve the files document: anything but the integer status 200 with a body, 404 included, is `E_FILES_DOC`.
3. Parse both as strict JSON (6.1): a key document that does not parse is `E_KEY_DOC`; a files document that does not parse, or is not an object, is `E_FILES_DOC`.
4. The two documents describe the same host (`E_FILES_DOC`), compared as in 9.6 step 4: a key document that names another host or protocol fails here (`invalid/files-key-doc-other-host`).
5. Check the key document by 9.2 (`E_KEY_DOC`).
6. Check `files`: an object holding every required member, then each known member in ascending name order, by the rules above (`E_FILES_DOC`).

Unknown members are dropped from the result (`files/unknown-members`). An unrooted host's files document is supplied out of band, as its key document and mesh document are (2.5).

**Which document.** A host may serve a mesh document, a files document, or both. A client that knows both retrieves the mesh document first and, when it resolves, uses it (9.6). Only when the mesh document's retrieval answers 404 does the client retrieve the files document: then a files document that is not retrieved (anything but the integer status 200 with a body) leaves the host with neither, and the result is `E_MESH_DOC`, while one that is retrieved and fails steps 3 to 6 is `E_FILES_DOC`. Any other failure of the mesh document stays `E_MESH_DOC`, and the files document is not retrieved. A client of `spec-0.7.0`, which knows the mesh document only, gets a 404 from a files host and fails safe with `E_MESH_DOC`, never with a wrong answer (`invalid/mesh-files-host-only`). Like `E_MESH_DOC`, `E_FILES_DOC` is a resolution code: a verifier never needs the files document.

**The bindings file** (`schemas/files-bindings.schema.json`) holds the whole binding history of one name, not an answer as of an instant: `{"name", "bindings": [{"fn_hash" | "class_hash", "since", "until"?}...]}`.

- `name` is the name it was requested for. Each binding has exactly one of `fn_hash` and `class_hash` (16.1), 64 lowercase hex digits, and `since`, an instant; `until`, an instant later than `since`, is present when the binding was closed (9.7).
- The bindings are strictly ascending by `since`, and each begins at or after the `until` of the one before, when that one has an `until`. A binding without `until` ends where the next begins (a rebinding), or is still open.
- **The binding as of an instant `T`** is the last binding whose `since` is at or before `T`, unless its `until` is at or before `T`; with none, or with that one closed, the name is unbound at `T`. This is the binding a mesh's bindings answer (9.7) gives as of `T` (`files-bindings/*`).
- The file is the publisher's statement, unsigned like 9.7's answer. Verification does not need it: step 7.1 checks `fn_hash` from the receipt. A name with no bindings file (a 404) is not bound on the host, as `E_NAME_UNBOUND` would say.

**The versions file** (`schemas/files-versions.schema.json`) is 9.8's answer without the `from` and `to` bounds: `{"cell", "versions": [{"tx", "asof", "receipt"}...], "next"?}`.

- `cell` is the cell (4.4) with its `fn_hash`, and its id is the `{cell_id}` the file was requested by. Each entry gives the `tx`, `asof` and receipt hash (8.3) of one receipt the host serves for the cell, with `tx` at or before `asof` (8.2). The entries are strictly ascending by `tx`, then by receipt hash, as in 9.8, across pages. Withdrawals (8.1) are listed as 9.8 lists them, as any version: the reader sees `withdrawn` in the receipt.
- **Pages.** A page holds at most 1,000 entries. A cell with more versions has more pages: every page but the last holds exactly 1,000 entries and names the next in `next`, a URL on the host (or on its loopback origin, 9.6); the last page has no `next`. Pages are written in advance and only grow: a page that fills up gains `next` when the following page is written.
- **The version as of `T`** (D131). The reader takes the version the `ok` rule of 5.5 gives: of the entries whose `tx` and `asof` are both at or before `T`, the last in the file's order. An entry whose `tx` is at or before `T` but whose own `asof` is later states nothing about `T` yet (step 5 accepts only a receipt `asof` at or before the requested one), so the version before it is taken (`asof-pick/asof-later-than-tx-skipped`). With no such entry, the cell has no value as of `T`, as a mesh's `not_covered` says (`asof-pick/before-first-version`). With no `T`, the reader takes the last entry and says so: the latest in the files, as published.
- The reader fetches that receipt at `receipt`, verifies it by section 10 with the host's key document alone, and checks that it hashes to the entry's hash and that its cell, `tx` and `asof` are the file's cell and the entry's (`E_FILES_DOC` otherwise; a receipt that fails section 10 is reported with that section's code). A withdrawal answers as a mesh's `not_covered` with that receipt does (5.5, `asof-pick/withdrawn`). The `asof-pick` vectors give a versions file, an `asof` and the receipt taken.

**The members file, in place of a slice** (`schemas/files-members.schema.json`): `{"name", "fn_hash", "members": [{"cell_id", "args"}...], "next"?}`.

- It lists every stored cell of the function `name`, bound to `fn_hash`, that the files hold, as of the last write: each cell's arguments, all bound (typed scalars, no slice marker), and its id, which is the id (4.4) of the cell `{"args", "fn", "fn_hash", "ns"}` that `name`, `fn_hash` and `args` make. Members are listed **in the order the host first published them**, and never reordered: each write appends the cells it adds, in ascending cell id among themselves. A cell appears once across all pages. Pages hold at most 1,000 members and are paged as versions files are, so a full page never changes again (D130). A reader filters and does not rely on any order.
- A reader answers a slice from it: it keeps the members whose arguments match the slice (10.1 step 7.5's membership: fixed arguments equal, ranged ones within the range, open ones any) and reads each member's versions file for its version as of `T`. A member with no version as of `T` (its first version's `tx` is after `T`) is not a member as of `T`, and the reader drops it. So a slice can be answered as of any instant from the files, at the cost of one versions file per member; what the files cannot give is the membership as of a past instant beyond what the versions files show.

**The publisher's catalogue** (`schemas/catalog.schema.json`), at `catalog`: `{"host", "proto", "generated", "entries": [...]}`.

- `host` is the host it was fetched from, `proto` is `"datumesh/1"`, and `generated` is the instant it was written.
- Each entry describes one function or class under the host: `name`, a full name (2.3) whose host is `host`; `kind`, `"function"` or `"class"`; `publisher`, the host (D108); `cells`, the count of its stored cells, an integer by 5.5's integer rule; and optionally `label` and `description`, each 1 to 1024 bytes valid by 3.5, and `facets` (16.8). Entries are strictly ascending by `name`, each name once. Unknown members are ignored, at the top level and in entries.
- It is unsigned, like the mesh document: TLS authenticates the host. It is what a listing reads (16.8): a listing mesh checks the host's key document and this catalogue, and lists within its own limits. A mesh MAY serve the same form at its own catalogue path.

A failure of an index file or of the catalogue is `E_FILES_DOC`, as the files document's is: a resolution code, never a verification result.

**Verification is unchanged.** Every receipt a files host serves is signed by a key of its key document and verifies by section 10 with that document alone, as any receipt does. The files add no verification step and no code to 10.1. That is why a folder of files is enough: the signatures carry the trust, and the index files only help a reader find the receipts.

**Immutability, the publisher's obligation.**

- Content-addressed files (receipts, descriptors, manifests, blobs) never change once written.
- Index files only grow: a new version, a new binding, a close, a new member, a new page, a page's `next`. A publisher never removes a version or rewrites a past binding, and the no-backdating rule of 9.7 holds for the clock of whatever writes the files.
- A reader cannot see a file's history, as a key document's reader cannot (9.2). A rewritten files host can hide a version but cannot forge one: a receipt the host's key did not sign does not verify.

**What a files host cannot answer** (informative):

| A request | On a files host |
|---|---|
| a cell as of an instant | answered by the reader from the versions file |
| a slice | answered by the reader from the members file and each member's versions file |
| a computed cell | evaluated by the reader's own engine from the descriptors and the input receipts; the result is the reader's, signed by no one |
| `find` | not available; the catalogue is the list |
| `whatif`, jobs, `verify` as a service | not available; the reader does that work itself |
| `describe` of a short id or an object id | not available; `describe` of a full name works from the catalogue and the bindings file |
| freshness | the reader cannot know that the files are current; it says "as published", with the newest `tx` it saw |

**What a reader can conclude about time** (informative; since `spec-0.7.3`, D141). A files host has no clock but its publisher's, and nothing in its files proves when they were written:

| Time | What a reader of a files host can conclude |
|---|---|
| a receipt's `tx`, `asof` and `issued` | **Signed claims of the publisher, and nothing more.** The signature proves who stated them, and verification step 4 proves `tx <= asof <= issued`. Nothing proves when the receipt was made or first served: a `tx` five days before the run that wrote it is legitimate (a record time, which 9.7's rule does not cover), and is equally consistent with "recorded then" and "typed in later". |
| a version's place in the history | The versions file is ordered by `tx` and only grows. A reader who kept an earlier copy can detect a rewrite, or an entry inserted under an older `tx`; one who did not cannot. A host can hide a version but cannot forge one. |
| a binding's `since` and `until` | Weaker still: the bindings file is unsigned and only TLS authenticates it. 9.7's no-backdating rule binds "the clock of whatever writes the files", which on a files host is the publisher's, so it is an obligation no reader can check. |
| freshness | None: "as published, newest `tx` seen", as above. |

A reader and its documentation call these times **stated by the publisher**. A mesh's times are also its statements, but a mesh enforces no-backdating at its own write path and answers under its own clock; a files host does neither. A later revision may add a signed write log, time-stamped as result roots are, which would make "not after" provable and a backdated binding detectable; its records would use the record's own segment format, the one the packed layout of this section's successor uses, not a format of their own (`spec-0.8` or later).

*Rationale.* A separate document keeps 9.6, and every client that reads it, exactly as they were: such a client fails safe at a files host. The index files hold histories, not answers, so the rules that give a mesh's answer as of an instant (9.7's binding, 5.5's `ok`) give the reader's from them, and the reader's answers equal a mesh's for the same published lines. Nothing in a files host is trusted that a mesh's envelope would not also leave unverified: the receipts are signed, and everything else only finds them.


## 10. Verification

### 10.1 Procedure

A verifier runs these steps in order and stops at the first failure, reporting its code. Within a step, members are examined in canonical (JCS) order, depth first, so the reported error is deterministic.

1. **Parse** the bytes as strict JSON (6.1).
2. **Structure.** Check the receipt has exactly the members of 8.1 with the right JSON types (since `spec-0.7.0`, with `withdrawn` in place of `type` and `value` for a withdrawal), `proto` is `datumesh/1`, `cell` has exactly `args`, `fn`, `fn_hash`, `ns`, and every argument is a typed scalar or the slice marker. Since `spec-0.6.0`, an optional `source` (8.1) is a member only of a receipt with no inputs, and its shape is checked here. Failure: `E_SCHEMA`.
3. **Canonical form.** Check every member against its lexical rules: names, hex, instants, typed scalars (blobs included), licence, the summary, `inputs` ascending and unique, and limits. Each `inputs` entry is 64 lowercase hex digits or a slice entry: `slice:`, 64 lowercase hex digits, `:`, 64 lowercase hex digits (135 characters); anything else is `E_CANON_HEX`. `value` is checked against `type`; a withdrawal's `withdrawn` is a string under the string rules with the summary limit. Since `spec-0.6.0`, `source` is checked by the rules of 8.1, in member order, between `sig` and `summary`.
4. **Consistency.** These checks run in the order listed, not in JCS order:
   - No slice markers in `cell.args` or `valid` (`E_SLICE`).
   - `publisher` equals `cell.ns` (`E_PUBLISHER_MISMATCH`).
   - Every member of `valid` equals the same-named member of `cell.args` and is a date, instant or string, or since `spec-0.7.3` a year or month (`E_VALID_MISMATCH`).
   - `tx <= asof <= issued` (`E_TIME_ORDER`);
   - since `spec-0.6.0`, with a `source`, `retrieved <= issued` (`E_TIME_ORDER`).
5. **Key.** Resolve the keys of the host in `computed_by` (9.3) and find the key with the given id (`E_KEY_UNKNOWN`). Check that `issued` is in its window (`E_KEY_NOT_VALID`).
6. **Signature.** Verify `sig` over `payload` (8.3) with that key (`E_SIGNATURE`). Let `R` be the first 32 bytes of `sig`, `S` the last 32 as a little-endian integer, `A` the public key, and `k` = SHA-512(`R` ‖ `A` ‖ `payload`) as a little-endian integer, reduced mod `L`. Reject if:
   - `S >= L`, the group order;
   - the encoding of `A` or of `R` is not canonical: its `y` is at or above p = 2^255 − 19, or `x = 0` with the sign bit set;
   - `A` or `R` does not decode to a curve point;
   - `A` or `R` has small order (its order divides 8).

   Otherwise, accept exactly when the canonical encoding of [S]B − [k]A equals the bytes of `R` (the cofactorless equation). Compute − [k]A as the negation of the point [k]A, or as [k](−A). Do not compute it as [L − k]A: for a mixed-order `A`, [L]A is not the identity, so that gives a different point. A key with a small-order component that is not itself small order (mixed order) is not rejected. These are the rules of libsodium's `crypto_sign_verify_detached`. The `receipt/ed25519-*` and `invalid/receipt-ed25519-*` vectors test each rule with signatures a permissive (cofactored) verifier accepts. A receipt that passes steps 1-6 is **signature-valid**.
7. **Recomputation** (optional; makes the receipt **fully verified**). Step 7 applies to computed receipts; a withdrawal has no inputs and stops after step 6, at level `signed`, whatever recomputation data is supplied (since `spec-0.7.0`, D123):
   1. Obtain the descriptor for `cell.fn_hash` (`E_FN_UNAVAILABLE` when none is obtained). First check that it hashes to `cell.fn_hash` (`E_FN_HASH_MISMATCH`), before anything else about it. Then check that it is canonical (sections 6-7, units, `order` and `extent` included, and since `spec-0.5.0` `classes` and `default`), reporting a failure with the code canonicalising it on its own would give. For `lang = "formula"` this does not include the formula rules of 15.6 (`order` present, the body the print of its AST, `inputs` derived): those are `define`'s and a formula evaluator's, and the formula codes are not verification codes.

      What is obtained is a JSON value, and its hash is SHA-256 of that value's canonical bytes. A verifier that obtains the descriptor as bytes parses them strictly first (6.1), reporting a parse failure with its code. An implementation whose interface also takes text in place of a parsed value says which it takes; text is then the obtained bytes. Only obtaining nothing is unavailability: a JSON `null`, or any other value that is not the descriptor, is a descriptor offered, and fails the hash check (`E_FN_HASH_MISMATCH`), as there is no null value (3.6).
   2. `cell.args` names exactly the declared arguments, each with its declared type: first any undeclared argument (`E_ARG_UNKNOWN`), then any unbound declared argument (`E_ARG_MISSING`), then any type mismatch (`E_ARG_TYPE`), each in JCS order of names.
   3. `valid` holds exactly the declared valid-time arguments (`E_VALID_MISMATCH`).
   4. `type` equals the declared return type: `signature.returns`, or its `type` member when it is an object (`E_RETURN_TYPE`).
   5. For each hash in `inputs`, in order:
      - obtain the receipt offered for it (`E_INPUT_UNAVAILABLE` if none);
      - verify it through step 6 (`E_INPUT_INVALID`);
      - check that it hashes to the listed hash (`E_INPUT_UNAVAILABLE`);
      - check it is a cell of a declared input function (`E_INPUT_UNDECLARED`);
      - check its `asof` is at or before the receipt's `asof` (`E_TIME_ORDER`).

      For each slice entry, in its place in `inputs` (since `spec-0.4.0`):
      - obtain the manifest offered for the entry (`E_INPUT_UNAVAILABLE` if none); parse it strictly; check its structure, `{"members", "slice"}` with the slice object's structure included (`E_SCHEMA`); then its canonical form: each member 64 lowercase hex digits (`E_CANON_HEX`), then ascending and unique (`E_CANON_SET`), then at most 1,048,576 (`E_CANON_LIMIT`), then the slice object (4.4);
      - check that the slice object hashes to the entry's slice id and the members array to its members hash (`E_INPUT_UNAVAILABLE`, as for a receipt with another hash);
      - check that the slice's function (`ns/fn`, or the version slice's cell's) is a declared input function (`E_INPUT_UNDECLARED`);
      - for each member hash, in order: obtain the receipt (`E_INPUT_UNAVAILABLE`); verify it through step 6 (`E_INPUT_INVALID`); check its hash (`E_INPUT_UNAVAILABLE`); check that its cell belongs to the slice: the same `ns`, `fn` and `fn_hash`, the same argument names, bound arguments equal (the same typed scalar), ranged arguments of the range's type and within it, `lo <= v <= hi` in that type's order (numbers numerically, so `9.5` and `10` are within `[9..10.5]`; dates and instants chronologically; strings by code point), and any value, of any type, for an open argument; for a version slice, the same cell with a `tx` in `[from, to]`; for a value slice (provisional), a cell of its `cell` slice whose receipt states the slice's `value`, the same typed scalar; then, for a membership slice, that no member before it in the manifest is the same cell (`E_SLICE_MEMBER`, so of two such members the second is reported, before its `asof`); then check its `asof` is at or before the receipt's (`E_TIME_ORDER`). A version slice may list several versions of its one cell.

      If there is at least one input receipt, slice members included, `tx` must be at or after the latest of their `tx`s, and at or before the receipt's `asof` (the bound of step 4): earlier than the latest is `E_TIME_ORDER`. Since `spec-0.7.0` (D125) the latest may be raised by a withdrawal that left a slice member out (8.2), which the verifier cannot see, so `tx` is not required to equal it.
   6. Evaluate the function (for `stored`: look the value up as of `asof`). The result's `type` and `value` must equal the receipt's lexically (`E_VALUE_MISMATCH`).

      **A superseded input** (since `spec-0.4.0`). When the value differs and the evaluation's lineage is available (the `inputs` entries the evaluation read, with the receipts of those `inputs` does not list), the verifier checks whether an entry `e` of the receipt's `inputs` was replaced. The lineage is a set: its order does not matter. `e` is replaced when the lineage does not list `e` and lists an entry `n` that `inputs` does not list, such that:
      - for a receipt hash `e`: a receipt is offered for `n`, it is signature-valid through step 6, it hashes to `n`, it has the same cell id (4.4) as `e`'s receipt, and its `tx` is strictly later than that receipt's `tx`. Its `tx` is not compared with the receipt's `tx` or `asof`, and nothing else about it is checked (not its `asof`, not its function);
      - for a slice entry `e`: `n` is a string that begins `slice:` followed by `e`'s slice id and `:`. The slice id alone decides: no manifest is read, and the rest of `n` is not checked.

      An item of the lineage that is not a string replaces nothing, and lineage items are not otherwise validated. If some `e` is replaced, the result is success at level `signed` with `E_INPUT_SUPERSEDED` reported (at path `$.inputs`): typically a backdated correction or a late member changed what the evaluation reads, so the receipt is historical, not wrong. Otherwise, and when no lineage is available, it is `E_VALUE_MISMATCH`. Step 7.7 runs after it as after `E_EVAL_UNAVAILABLE`.

      If the verifier cannot evaluate the function (it has no runtime for the descriptor's `lang`, an evaluation budget is exceeded, or its evaluator cannot obtain the inputs it needs), recomputation stops here with `E_EVAL_UNAVAILABLE`. A verifier that does not attempt step 7 reports no code. This is not a verification failure, and it is distinct from `E_FN_UNAVAILABLE` (no descriptor, 7.1) and `E_VALUE_MISMATCH` (evaluated, and different). The result is success at level `signed`, with the code reported alongside it (at path `$.value`, where an implementation reports paths): the receipt is still signature-valid, and the caller learns that recomputation did not happen and why. It is reported only after 7.1-7.5 have passed; a failure there is reported instead.
   7. **Blob content.** If content is supplied: `type` must be `blob` (`E_SCHEMA` otherwise), and the content must have exactly `length` bytes and a SHA-256 equal to the blob's hash (`E_BLOB_MISMATCH`). This sub-step needs no descriptor and no inputs. It runs last: after 7.6 when recomputing, otherwise directly after step 6. It also runs after 7.6 ended with `E_EVAL_UNAVAILABLE`: if it passes, the code is still reported; if it fails, its failure replaces the code as an ordinary failure. Content of blob arguments is checked the same way by whoever retrieves it.

   A receipt that passes 7.1-7.6 is at level `recomputed`; otherwise it stays `signed`.

   **What verifier libraries of `spec-0.4.0` must do.** At level `signed`: accept slice entries in step 3 (their form, their place in the ascending order, one entry each for the limit), and nothing else changes, so every result of `spec-0.3.0` stands. In descriptors (7.1): accept `signature.order` and argument `extent`, with their canonical-form checks. At level `recomputed`: the manifest and member checks of step 7.5, the `tx` rule over input receipts and members, and `E_INPUT_SUPERSEDED` in 7.6 when a lineage is offered. A resolver supplies descriptors, receipts by hash (members included), manifests by entry and the evaluation (with its lineage, when it has one). A verifier needs no formula evaluator to do any of this: evaluation comes from the resolver, as for every language. The unit list of `units.md` gains `min`, `h`, `d`, `km` and `deg`. Step 7.7 does not change the level: passing it is reported separately, as `blob_checked`.

Signature-valid means the holder of key `computed_by` stated this value. Whether to trust that party is policy, outside this specification.

### 10.2 Error codes

The four failure classes a verifier distinguishes are: bad canonical form (parse, schema and canon codes), unknown or unusable key (key codes), bad signature, and value mismatch on recomputation (the remaining codes). Two codes, `E_EVAL_UNAVAILABLE` and `E_INPUT_SUPERSEDED`, are not failures: they are reported with success at level `signed` (10.1 step 7.6). The formula codes of section 15.11 are not verification codes. Nor are the last five (since `spec-0.4.1`, `spec-0.4.2` and `spec-0.4.3`): `E_JOB_UNKNOWN`, `E_SLICE_AT_CELL` and `E_NAME_UNBOUND` are a mesh's answers about a request, in an envelope (5.5), `E_MESH_DOC` a result of cross-mesh resolution (9.6), and `E_FOREIGN_UNAVAILABLE` a mesh's or resolver's answer, in an `error` envelope, that a foreign mesh could not be reached (5.5). Since `spec-0.5.0` more are neither: `E_UNROOTED_INPUT` is define's (2.5), `E_NAMESPACE_SUSPENDED` a write refusal (9.9), the "class" codes are define's and a reader's of object keys (16), `E_SHORT_ID_AMBIGUOUS` a mesh's answer about a request, in a `bad_request` envelope (16.8), as are `E_KEY_NORMALISATION` and `E_KEY_ENCODING` when a call raises them (5.5, 5.8), and `E_DESCRIBE` a client's check of a describe answer (16.8). Their answer formats are a later step. Since `spec-0.7.1` three more are neither: `E_LISTED_ELSEWHERE`, a mesh's answer about a request, in a `not_covered` envelope (5.5); `E_FILES_DOC`, a result of resolving a host of plain files (9.10); and `E_KEY_NOT_HELD`, the reference mesh's answer at its convenience routes, in no protocol envelope (5.6).

| Code | Step | Meaning |
|---|---|---|
| `E_PARSE_JSON` | 1 | Not strict JSON: invalid UTF-8, BOM, lone surrogate, NaN/Infinity, syntax error. |
| `E_PARSE_DUPLICATE_KEY` | 1 | A member name repeated in one object. |
| `E_PARSE_URI` | URI | Not `cell://<path>[?<query>]`, has a fragment, userinfo or a port, an empty query, or a parameter without `=`. |
| `E_SCHEMA` | 2, 7 | Missing or extra member, wrong JSON type, wrong `proto`, null; content supplied for a value that is not a blob (7.7); since `spec-0.6.0`, a `source` on a receipt with inputs, or a `source.name` that is the publisher's host. |
| `E_CANON_NAME` | 3 | Invalid DNS name, namespace, function name, code language or key reference. |
| `E_CANON_ARG_NAME` | 3 | Invalid or reserved argument name. |
| `E_CANON_ARG_DUPLICATE` | URI | An argument or `asof` repeated in a URI. |
| `E_CANON_ARG_ORDER` | URI | URI arguments not in ascending order, or `asof` not last. |
| `E_CANON_PERCENT` | URI | Non-canonical percent-encoding or non-UTF-8 bytes. |
| `E_CANON_TYPE` | 3 | Unknown type name, value of the wrong JSON type, or a valid-time declaration of a type other than date, instant, string, year or month (year and month since `spec-0.7.3`). |
| `E_CANON_NUMBER` | 3 | Number not in canonical decimal form. |
| `E_CANON_UNIT` | 3 | A number declaration without a unit, a unit on anything else, `returns` in the wrong form, a unit not in `units.md`, or a unit reference to no string argument; when resolving a unit, a value that is not a unit. |
| `E_CANON_DATE` | 3 | Date not `YYYY-MM-DD` or not a calendar day. |
| `E_CANON_INTEGER` | 3 | Since `spec-0.7.3`: integer not in its one form (3.8). |
| `E_CANON_YEAR` | 3 | Since `spec-0.7.3`: year not four digits `0001` to `9999` (3.9). |
| `E_CANON_MONTH` | 3 | Since `spec-0.7.3`: month not `YYYY-MM` with a year as above and a month `01` to `12` (3.9). |
| `E_CANON_INSTANT` | 3 | Instant not `YYYY-MM-DDTHH:MM:SS.ffffffZ`, not a real time, or a leap second. |
| `E_CANON_STRING` | 3 | Control, unassigned or surrogate code point, not NFC, or empty summary. |
| `E_CANON_BLOB` | 3 | Blob not `<sha256>:<length>:<media type>` as in 3.7. |
| `E_CANON_HEX` | 3 | Hash, key id, signature or slice entry not lowercase hex of the right length. |
| `E_CANON_LICENCE` | 3 | Licence neither an SPDX identifier nor an `https://` URL; since `spec-0.6.0`, also a `source.url` or `source.takeover` that is not an `https://` URL. |
| `E_CANON_SET` | 3 | `inputs`, an extent or manifest members not strictly ascending; `order` not every argument exactly once. |
| `E_CANON_LIMIT` | 3 | A limit from 4.5 exceeded. |
| `E_SLICE` | 4, unit | A slice marker in a receipt, or in an argument a unit refers to; a slice object without an open or ranged argument. |
| `E_PUBLISHER_MISMATCH` | 4 | `publisher` differs from `cell.ns`. |
| `E_VALID_MISMATCH` | 4, 7 | `valid` does not echo exactly the valid-time arguments. |
| `E_TIME_ORDER` | 4, 7 | `tx <= asof <= issued` fails, an input receipt's `asof` is after the receipt's, or computed `tx` is not the latest input `tx`, or, since `spec-0.6.0`, `source.retrieved` is after `issued`. |
| `E_ARG_UNKNOWN` | URI, 7 | An argument the function does not declare. |
| `E_ARG_MISSING` | URI, 7, unit | A declared argument not bound (slices are written `*`). |
| `E_KEY_UNAVAILABLE` | 5 | The key document could not be retrieved: any non-200 status (404 included), redirect, or network, DNS-resolution, TLS or timeout failure. |
| `E_KEY_DOC` | 5 | The key document is malformed or breaks a rule of 9.2. |
| `E_KEY_UNKNOWN` | 5 | The host's key document has no key with that id. |
| `E_KEY_NOT_VALID` | 5 | `issued` is outside the key's validity window. |
| `E_SIGNATURE` | 6 | The Ed25519 signature does not verify. |
| `E_FN_UNAVAILABLE` | 7 | No descriptor found for `fn_hash`. |
| `E_FN_HASH_MISMATCH` | 7, unit | The descriptor does not hash to `fn_hash`. |
| `E_ARG_TYPE` | 7, unit | An argument's type differs from its declaration. |
| `E_RETURN_TYPE` | 7 | `type` differs from the declared return type. |
| `E_INPUT_UNAVAILABLE` | 7 | An input receipt cannot be found, or the one found has another hash. |
| `E_INPUT_INVALID` | 7 | An input receipt is not signature-valid. |
| `E_INPUT_UNDECLARED` | 7 | An input receipt, or a slice, is of a function not in the descriptor's `inputs`. |
| `E_SLICE_MEMBER` | 7 | A member receipt does not belong to its slice, or two members of a membership slice are one cell. |
| `E_VALUE_MISMATCH` | 7 | Recomputation gives a different type or value. |
| `E_EVAL_UNAVAILABLE` | 7 | The verifier could not evaluate the function (7.6). Not a failure: reported with success at level `signed`. |
| `E_INPUT_SUPERSEDED` | 7 | Recomputation read a later version of an input cell, or other members of an input slice (7.6): the receipt is historical, not wrong. Not a failure: reported with success at level `signed`. |
| `E_BLOB_MISMATCH` | 7 | Blob content has another length or hash than the blob states. |
| `E_ENVELOPE` | envelope | A response envelope breaks a rule of 5.5, its HTTP status does not match its outcome, or its receipt does not answer the request. |
| `E_JOB_UNKNOWN` | envelope | In a `bad_request` envelope at a job URL: the job is unknown or expired (5.5). A mesh's code, not a client's. |
| `E_MESH_DOC` | mesh | The mesh document cannot be retrieved, is malformed, breaks a rule of 9.6, or disagrees with the key document on `host` or `proto`. Never a verification result. |
| `E_SLICE_AT_CELL` | envelope | In a `bad_request` envelope: the `/cell` request has a slice marker; slices are read at the slice endpoint (5.6). A mesh's code. |
| `E_NAME_UNBOUND` | envelope, call | In a `not_covered` envelope: the name (or alias) is not bound as of the requested `asof`; it may be bound later. A mesh's code; also a call's (5.8). |
| `E_FOREIGN_UNAVAILABLE` | envelope, mesh | In an `error` envelope, with HTTP 502 and `detail`: the cell belongs to another mesh, which could not be reached (offline, network, DNS, TLS, timeout, a refused connection). A mesh's or resolver's code, never a verification result (since `spec-0.4.3`). |
| `E_UNROOTED_INPUT` | define | A function under a rooted namespace whose `inputs` name a function under an unrooted one (2.5). Define's code, never a verification result (since `spec-0.5.0`). |
| `E_NAMESPACE_SUSPENDED` | write | A write under a suspended namespace: `put_version`, a stored receipt signed by its host, `bind_name` or `define` (9.9). A write refusal, never a verification result (since `spec-0.5.0`). |
| `E_CLASS_MEMBER` | class | A class descriptor member breaks its rule (16.1): a string key without a known `key_normalisation`, one on another type, the steward's process not an https URL, `open` without `final` or naming no method, `maps` not URIs, `inverse` without its `by_` method, an `extent` function of the wrong signature, `lookup` naming no method or a lookup method that does not take exactly one string argument `label` and return a key of this class. Since `spec-0.5.0`. |
| `E_CLASS_PARENT` | class | The parent's class descriptor is not known to define (16.2); since `spec-0.5.0` also the define of a method body using `super` when no class name is bound to the parent's hash in the definer's environment (16.3). |
| `E_CLASS_INHERIT` | class | A subclass redeclares (and so could retype or remove) a parent key (16.2). |
| `E_CLASS_OVERRIDE` | class | An override changes the method's signature, return type or unit (16.2). |
| `E_CLASS_FINAL` | class | A subclass of a `final` class overrides a method not marked `open` (16.2). |
| `E_CLASS_METHOD` | class | A method's function is unknown, has no `order`, or does not take the class keys first with their types (16.2), a string key's argument carrying exactly the key's `key_normalisation` (absent meaning `none`); `same_as` or a `by_` method of the wrong return. |
| `E_CLASS_INTERFACE` | class | `implements` names a class that is not a keyless interface the define knows, or an interface method is not implemented with its signature (16.2). |
| `E_CLASS_OWNER` | class | A namespace defines a class under another namespace (16.2). |
| `E_KEY_NORMALISATION` | class | A string key value is not canonical under its key's normalisation, or a call's string argument under its argument's `key_normalisation` (16.4, 7); it is rejected, never repaired. In a call, a mesh answers it in a `bad_request` envelope (5.5, 5.8), never in an `error` one. |
| `E_KEY_ENCODING` | class | An object key string is malformed or not its canonical encoding (16.5). In a call's class-typed position, a mesh answers it in a `bad_request` envelope (5.5, 5.8), never in an `error` one. |
| `E_SHORT_ID_AMBIGUOUS` | envelope | In a `bad_request` envelope: a short id names more than one cell or object (16.8). A mesh's code. Since `spec-0.5.0`. |
| `E_DESCRIBE` | describe | A describe answer breaks 16.8: its shape, a hash or id that does not follow from what it states, or methods that are not its class's. A client's code, like `E_ENVELOPE`. Since `spec-0.5.0`. |
| `E_WHATIF_UNSUPPORTED` | whatif | In a `bad_request` envelope: a `whatif` request whose `solve` the mesh does not offer (5.9). A mesh's code, never a verification result. Since `spec-0.6.0`. |
| `E_WHATIF_NO_SOLUTION` | whatif | A request fault, not a formula fault: the `fault` of a `not_covered` envelope to a `whatif` request with `solve`, when no value of `vary` within its bounds and fuel reaches `equals` (5.9). Never a verification result. Since `spec-0.6.0`. |
| `E_LISTED_ELSEWHERE` | envelope | In a `not_covered` envelope (404), with `mesh` and `name`: the name is listed by this mesh from another mesh, which holds its cells (5.5, 16.8). A mesh's code; a verifier treats it as `E_NAME_UNBOUND`, never as a verification result. Since `spec-0.7.1`. |
| `E_FILES_DOC` | files | The files document of a host of plain files cannot be retrieved, is malformed, breaks a rule of 9.10, or disagrees with the key document on `host` or `proto`; or one of its index files or its catalogue breaks its rules or disagrees with a receipt it lists (9.10). Never a verification result. Since `spec-0.7.1`. |
| `E_KEY_NOT_HELD` | convenience | The reference mesh's 404 `not_covered` answer at its convenience routes (CSV and Arrow slices, `/x/interval`) for a bound string key value with no member at any date, with `arg`, `value` and `held` (5.6). Carried by no protocol envelope; never a verification result. Since `spec-0.7.1`. |

"URI" marks codes raised while parsing a cell URI (5.4), "whatif" marks codes of a whatif request (5.9, since `spec-0.6.0`), "envelope" codes raised while checking a response envelope (5.5), "mesh" codes raised in cross-mesh resolution (9.6), and "unit" codes raised while resolving a unit (7.1), and since `spec-0.5.0` "define" and "write" codes a mesh's define and write paths raise, and "class" codes raised in defining a class (16.2) and in reading object keys (16.4, 16.5), and "describe" checking a describe answer (16.8), and since `spec-0.7.1` "files" codes raised resolving a host of plain files (9.10) and "convenience" the reference mesh's convenience routes (5.6). None of them is a verification result. Canonicalising a scalar, cell, reference or descriptor on its own uses the same codes as steps 1-3.

### 10.3 Licence entitlement

Since `spec-0.4.3`. A verifier MAY check whether a receipt's licence is the one the inheritance rule (8.5) gives. The check is optional and separate from verification: it is run on a receipt that has passed 10.1 (at least through step 6, its input receipts verified as in step 7.5), it is not a verification failure, and it adds no code to 10.1 or 10.2. It answers **entitled** or **not entitled**, with a **reason**: a string, not an error code.

**Given:**
- R, a receipt;
- L, the licences of R's input receipts, slice members included, one per receipt, as step 7.5 obtains them. An implementation may take the receipts or their licences. One that collects L from receipts and manifests does not repeat 10.1, but obtains each input as step 7.5 does, in `inputs` order (a slice's members in manifest order), with its codes (since `spec-0.5.0`, stated): a receipt not supplied, or of another hash, `E_INPUT_UNAVAILABLE`; one that is not signature-valid, `E_INPUT_INVALID`; a manifest not supplied, or of another slice or members, `E_INPUT_UNAVAILABLE`, and a malformed one its own code. Declared inputs, membership and time order are verification's (10.1), whose passing is the check's precondition. A non-empty L given for an R whose `inputs` is empty is the caller's error, as below;
- K, the key document (9.2, already checked) of R's publisher's host, the host of `R.cell.ns`, even when `computed_by` names another host (8.5). A K of another host is the caller's error, reported as a misused function is (as a malformed request description is, 5.5), never as a reason.

Let `fn` be `R.cell.ns + "/" + R.cell.fn`, and D be K's `declarations` (none when absent).

**Procedure:**
1. Apply the rule of 8.5 to L, D, `fn` and `R.issued`, with `R.licence` standing for the mesh's own licence of step 1 there.
2. If the rule refuses, the answer is **not entitled**, with the reason of the step that refused, in the rule's order: `share_alike_conflict`, `restricted_conflict`, `not_declared` or `declaration_not_open`. The mesh should have answered `unlicensed` and signed nothing.
3. If the rule gives a licence other than `R.licence` (compared byte for byte), **not entitled**: `licence_mismatch`.
4. Otherwise **entitled**, with the rule's reason: `no_inputs` (R has no input receipt, so the rule does not constrain its licence: a stored receipt, a constant, or a receipt whose only inputs are empty slices), `open` (open inputs only), or `declared` (a restricted input, declared for `fn` and open at `R.issued`).

So R is entitled exactly when its licence equals what 8.5 gives and every restricted input licence has a declaration entry for `fn` open at `R.issued`. The eight reasons are `no_inputs`, `open` and `declared` (entitled) and `share_alike_conflict`, `restricted_conflict`, `not_declared`, `declaration_not_open` and `licence_mismatch` (not entitled). A library implements the check as a pure function of R, L and K; the `entitlement` vectors (section 11) test it.

Since `spec-0.6.2`, a `public:` licence adds no new reason: a computed receipt over public inputs that carries the rule's licence is entitled with `open` (`entitlement/public-open`), and one that carries another licence is `licence_mismatch`.

The answer is about the licence only. An entitled receipt is no more valid than another, and a not entitled one is still signature-valid, and recomputed when it recomputes: what to do with it is the verifier's policy.

## 11. Test vectors

`vectors/<group>/<name>.json`, one vector per file, described by `schemas/vector.schema.json`. Every vector has `id` (its path without `.json`), `kind`, `description` and `valid`. An invalid vector has `error`: the exact code the reference tool reports. Since `spec-0.7.3` the vectors of that revision's units and types round are written by `tools/gen_vectors_0_7_3.py` (all of them new files; they cover the new units of `units.md` 2.3 and 2.5 to 2.7, the types `integer`, `year` and `month` in scalars, URIs, calls, slices, descriptors, receipts and units, and their formulas, and the durations of 15.10). Since `spec-0.7.1` the vectors of that revision are written by `tools/gen_vectors_0_7_1.py` (161 vectors, all of them new files; they cover `E_LISTED_ELSEWHERE`, listed results and unknown members in describe and find, a reused job, hosts of plain files with as-of picks over real signed receipts, and `E_KEY_NOT_HELD`), and the kinds `files`, `files-bindings`, `files-versions`, `files-members`, `catalog` and `asof-pick` are checked by `tools/files.py`, the reference checker of 9.10. Since `spec-0.6.2` the vectors of that revision are written by `tools/gen_vectors_0_6_2.py` (159 vectors, all of them new files; they cover the units `shares` and `pure` and a rate per `shares`, 7.1, `last_by` and `first_by`, 15.13, the named `test_case` form, 7.3, and the `public:` licence, 8.1 and 8.5). Since `spec-0.6.1` the vectors of that revision are written by `crosscheck/generate_061.py` (142 vectors, all of them new files; they cover DNS segments in names, 2.3, the `test_case` convention, 7.3, and `publisher` in describe answers, 16.8). Since `spec-0.6.0` the vectors of that revision are written by `crosscheck/generate_060.py`; an `envelope` request may carry `overrides` and `solve` (5.9), and a `describe` input may be a function answer (16.8).

| Kind | Input | Outputs when valid |
|---|---|---|
| `jcs` | `input`: JSON text | `canonical`, `sha256` |
| `scalar`, `cell`, `ref`, `function` | `input`: JSON text (or `input_hex`: raw bytes) | `canonical`, `sha256` |
| `uri` | `input`: URI, `signature`: function signature | `object` (cell reference), `canonical`, `sha256`, `https` (on mesh `mesh.example`) |
| `keyid` | `input`: public key hex | `key_id` |
| `keys` | `host`, `env`: what the HTTPS request returned | `key_ids`; since `spec-0.4.3`, `declarations` (the document's, as given) when the document has them |
| `receipt` | `input`: receipt JSON text; `keypair` (`seed`, `public`, `key_id`); `keys`: an `env` per host; optional `recompute`; optional `blob_hex`: content for step 7.7 | `canonical` (the signed payload), `sha256` (receipt hash), `sig`, `level` (`signed` or `recomputed`); `blob_checked` (true) when `blob_hex` is given; `code` (`E_EVAL_UNAVAILABLE`) when `recompute` has no `value` |
| `unit` | `input`: JSON text of an object with exactly `cell` and `descriptor` (any other shape is `E_SCHEMA`) | `unit`: the resolved unit of the cell's value (7.1), or null when the function does not return a number |
| `envelope` | `input`: the response body; `status`: the HTTP status; `keys`: an `env` per host; `request`: `{"cell_id", "asof"?, "job"?, "fn_hash"?, "mesh"?}` for step 5, with `job` (since `spec-0.4.1`) when the body answers `GET` of that job's `poll` URL, `fn_hash` the pin and `mesh` the host asked (since `spec-0.4.2`), and (provisional) `checks`, `true` when the request asked for the checks (16.10), here and for the slice endpoint; for the slice endpoint (5.6) `{"slice_id", "asof"?, "fn_hash"?, "mesh"?, "after"?}` | `outcome`, and when there is a receipt, `trust` and `receipt_hash`; for a slice page, `results`: each member's `{outcome, receipt_hash, trust}` in order |
| `batch` (since `spec-0.4.2`) | `input`: the response body; `status`: its HTTP status; `keys`; `requests`: one request description per item, as for `envelope` | for 200, `results`: per item `{outcome, receipt_hash?, trust?}` or `{error}`; otherwise `outcome` (5.7) |
| `whatif-cells` (provisional) | `input`: the response body; `status`: its HTTP status; `keys`; `cells`: for each cell of the request `{cell_id, request}`, `request` its text as sent; `overrides`: the canonical overrides (5.9); optionally `asof`, and `checks`, `true` when the request asked for them (16.10) | for 200, `results`: per item `{outcome}` or `{error}`; otherwise `outcome` (5.9) |
| `call` (since `spec-0.4.2`) | `input`: the call (5.8); `env`: `{"functions": {name: descriptor}, "aliases": {alias: name}, "descriptors": [descriptors known by hash]}`, and since `spec-0.5.0` `classes` (class name to flattened descriptor), `aliases_tx` (the alias snapshot's instant), `now` (the mesh's now, for an `asof` default or a lookup) `lookups` (class name to `{label: key encoding}`, the cells of the class's `lookup` method as of the call's `asof`), and since the classes round (K5) `class_descriptors`: a list of flattened class descriptors held by hash only, with no class name bound to them, the parents an override is compared with by hash (16.3) | `uri`: the cell URI it is written as; since `spec-0.5.0` `resolved` (16.7) when the vector carries it |
| `mesh` (since `spec-0.4.1`) | `host`; `env`: `{"keys": <env of the key document>, "mesh": <env of the mesh document>}`, each an `env` as below (9.6) | `bindings` (the URL) and `endpoints` (the known endpoint templates; unknown members dropped); provisional, `whatif_rule`, present exactly when the document has it as `"as_if_recorded"` |
| `slice` | `input`: JSON text of a slice object (4.4) or a manifest (15.13). It is a manifest exactly when it is an object with a `members` member; anything else is checked as a slice object (so `{"slice": …}` alone is `E_SCHEMA`, as a slice object without `args`) | `canonical`, `sha256`, `slice_id`; for a manifest also `members_hash` and `entry` |
| `class` (since `spec-0.5.0`) | `input`: a class descriptor's JSON text, as written (its own members, and `parent`); `name`: the class name; `env`: `{"functions": [descriptors], "classes": [flattened class descriptors], "definer": namespace, "generated"?: [method names]}`, where `generated` (provisional, the class layer) names the `super_` methods that define made (16.3) | `flattened` (the canonical bytes of the flattened descriptor, 16.2, as UTF-8 text) and `class_hash` |
| `subclass` (provisional, the class layer) | `input`: a class with a parent as its author writes it, JSON text, whose `methods` are function hashes or `{"formula", "signature"}`, optionally with `applies_from` (16.3); `name`: the class name; `env`: `{"functions": {name: descriptor}, "classes": {name: flattened descriptor}, "aliases", "descriptors"?, "class_descriptors"?}` | `methods` (each function that define makes, by method name: `body`, `fn_hash`, `inputs`; 16.3), `from_parent` (16.8), `flattened` and `class_hash` as for `class` |
| `normalisation` (since `spec-0.5.0`) | `rule`: a key normalisation; `text`: a string key value | none: a valid vector is canonical under `rule`, an invalid one is `E_KEY_NORMALISATION` (16.4), or 3.5's code (`E_CANON_STRING`, `E_CANON_LIMIT`) for a value that is not a valid string |
| `key` (since `spec-0.5.0`) | `input`: an object key string; optionally `class_hash`, the hash of the class it names, as the reader knows it | `decoded`: `{"class", "keys"}`, each key a typed scalar or a nested decoded object (16.5), the parse of the encoding and not an object; with `class_hash`, also `object` (the object, 16.5, a class-typed key as the typed string scalar of its encoding) and `object_id` |
| `describe` (since `spec-0.5.0`) | `input`: a describe answer's JSON text; `classes`: the flattened class descriptors the client holds, by name (a held class is found by its hash, 16.8; the name is not compared); optionally `functions`: the method function descriptors the client holds (step 6) | none: a valid vector passes 16.8, an invalid one is `E_DESCRIBE`, or 6.1's code for a text that is not strict JSON |
| `find-result` (since `spec-0.7.0`) | `input`: one result of a `find` (9.6), a JSON object; its members are the mesh's, of which `publisher` (the host of `fn`), `source` and `facets` are checked (16.8, C2) | none: a valid vector passes, an invalid one is `E_DESCRIBE` |
| `files` (since `spec-0.7.1`) | `host`; `env`: `{"keys", "files"}`, each an `env` as below, for the key document and the files document (9.10) | `files`: the known members of `files` (unknown ones dropped); an invalid vector has `E_FILES_DOC`, or the key document's `E_KEY_UNAVAILABLE` or `E_KEY_DOC` |
| `files-bindings` (since `spec-0.7.1`) | `input`: a bindings file's JSON text; `name`: the name it is requested for; optionally `asof` | with `asof`, `binding`: the binding open at `asof`, its known members only, or null (9.10) |
| `files-versions` (since `spec-0.7.1`) | `input`: one page of a versions file; `cell_id`: the cell it is requested for; `host` | none: a valid vector passes 9.10, an invalid one is `E_FILES_DOC` |
| `files-members` (since `spec-0.7.1`) | `input`: one page of a members file; `name`; `host` | none, as `files-versions` |
| `catalog` (since `spec-0.7.1`) | `input`: a catalogue's JSON text; `host`: the host it was fetched from | none, as `files-versions` |
| `asof-pick` (since `spec-0.7.1`) | `pages`: the JSON text of each page of a versions file, in order; `cell_id`; `host`; optionally `asof` (absent: the latest in the files); `receipts`: receipt hash to the JSON text of each receipt the host serves; `keys`: an `env` per host | `outcome`: `ok`, or `not_covered` for a withdrawal or no version; `picked`: the hash of the receipt taken, or null; an invalid vector has `E_FILES_DOC`, or the section 10 code of the receipt taken |
| `key-not-held` (since `spec-0.7.1`) | `input`: the body; `status`: its HTTP status | none: a valid vector passes 5.6's body rule, an invalid one is `E_ENVELOPE` |
| `define` (since `spec-0.5.0`) | `input`: a descriptor's JSON text; `name`: the full function name it is defined under | `canonical`, `sha256` (the function hash); an invalid vector has the first failure: the name (2.3), then the descriptor (section 7), then `E_UNROOTED_INPUT` (2.5). Formula descriptors' own define-time rules (15.6) are the `formula` kind's |
| `formula` | `input`: a formula source; `env`: `{"name", "signature", "functions": {name: descriptor}, "aliases": {alias: name}}`, and since `spec-0.5.0` `classes` (class name to flattened descriptor) `method_of` (the class whose method the function is, for `this` and `super`), and since the classes round (K5) `class_descriptors` (as for a `call`, 16.3) | `ast` (the canonical AST's JCS text), `ast_sha256`, `body`, `inputs` (the derived set), `returns` (type and unit), `asof_dependent`; an invalid vector has `error`, and `token` for `E_FORMULA_FORBIDDEN` |
| `formula-eval` | `world`: `{"functions": {name: {"descriptor", "bound"}}, "receipts": [stored receipts], "max_depth"?, "blobs"?, "classes"?}`, `classes` (since `spec-0.5.0`) the class bindings, name to `{"descriptor", "bound"}`, `blobs` (since `spec-0.4.2`) the content the resolver can give, SHA-256 to the content's hex; `cell`: `{"fn", "args"}`; `asof`; `fuel`? | `value`, `lineage` (the receipt's `inputs`), `tx`, `receipt_asof`, `fuel_used`, `receipt_hash`; an invalid vector has the evaluation code as `error`, and (provisional) with `E_FORMULA_STOP` may have `stop`: the call of the cell that stopped and the text, `{"cell", "text"}` (15.12) |
| `checks` (provisional, 16.10) | `world`, `cell` and `asof` as for `formula-eval`; optionally `overrides`: canonical overrides (5.9); `withheld`: the calls of the check cells that this reader may not receive; `elsewhere`: from the call of a cell of another mesh to that mesh's `checks` for it, or null when it is not known; `fuel`: that of each request, the figure's and every check's | `value`: the figure's, and `checks`: as the envelope's member (5.5); an invalid vector is a figure without a value, with its evaluation code, or has overrides that contradict themselves, with theirs (5.9) |
| `excel` | `excel` (the Excel formula), `doc` (the Microsoft page it follows), `documentation_derived` (true), `status`, `sample`, `excel_result`, `formula`, `signature`, `world`, `cell`, `asof` | as `formula-eval`, and `body`; `value` equals `excel_result` |
| `licence` (since `spec-0.4.3`) | `licences`: the input receipts' licences (slice members included; repeats allowed); `declarations`: the function's publisher's declarations (9.2), `{}` for none; `fn`: the function's full name; `issued`; `mesh_licence`: the mesh's own licence | `licence`: the result's licence by 8.5, or null when the mesh may not compute the cell (it answers `unlicensed`); `reason` (8.5) |
| `entitlement` (since `spec-0.4.3`) | `input`: a receipt's JSON text; `keys`: an `env` per host, the publisher's key document and the input receipts' included; `receipts`: receipt hash to the JSON text of each input receipt, slice members included; `manifests`: slice entry to manifest JSON text | `entitled` (a boolean) and `reason` (10.3) |
| `decimal` | `op`; `cases`: an array of argument arrays (canonical numbers; for `power` and `round` an integer second argument). Since `spec-0.7.3` also the ops `round_up` and `round_down` (as `round`), `neg`, `abs`, `floor`, `ceiling`, `pi` (no arguments), `cmp` (two numbers), `count`, `min` and `max` (the members, as for `sum`), `year`, `month`, `day` and `weekday` (a date), `business_days` (two dates; the default weekend), `year_fraction` (two dates and the convention), `interpolate` (an array of `[key, value]` pairs of numbers, then `x`; linear), `convert` (`x`, the unit converted from, the unit converted to) and `expr` (a fully parenthesised dialect expression over `+`, `-`, `*`, `/` and names, then an object giving each name a dimensionless number); dates are `YYYY-MM-DD`; optional `source` and `lines`: the file of the full decimal set the cases come from and each case's line number `i` there | `results`: each case's canonical result or fault code, to the last digit; for `cmp` the comparisons that hold as one number, the sum of 1 `<`, 2 `<=`, 4 `>`, 8 `>=`, 16 `=` and 32 `<>`; for `sqrt`, `exp`, `ln` and `pow` also `mpdecimal` (Python decimal's correctly rounded result, or null on a fault) and `hard_cases` (how many differ from the algorithm) |

**The full decimal set** (since `spec-0.7.3`, D135). 4,803,056 vectors of the dialect's arithmetic, every operation and built-in of 15.7 to 15.10 that takes numbers or dates, in 53 gzip files of JSON lines, one vector per line: `{"i", "op", "args", "class", "result"}` (a compound line carries `expr`, and `args` is then an object of its names' values; an `exp` line may carry `hard`). It is too large for the repository and is a release asset; `vectors-full/decimal/SHA256SUMS` holds its checksums. It was written from this document by `tools/gen_decimal_full.py` (seeded), which writes the same lines again, and is checked against two references written independently, `tools/fdecimal.py` with `tools/formula.py` and `tools/decimal_ref.py`. The vectors `decimal/sample-*` are a deterministic sample of it in the kind `decimal`, about 500 per file, written by `tools/gen_vectors_x_sample.py`: every class, every fault code, the range limit, ties and halves, and every `exp` hard case (15.9.3: the algorithm's result where it differs from the correctly rounded value, which the line's `hard` and the sample's `mpdecimal` carry beside it), 116 in all: 61 in `exp.jsonl.gz` and the 55 of `exp_hard_x55.jsonl.gz`. No operand is longer than 128 characters: 11 `atan2` lines whose x = -y had 129 characters were drawn again with canonical operands and carry `redrawn`; the sample keeps all 11.

A refusal (`licence` null) or a not entitled answer is a result, not an error: every `licence` and `entitlement` vector of `spec-0.4.3` is valid. Since `spec-0.5.0` an invalid one has `error`: a `licence` vector whose arguments break the rule's grammar (8.5), and an `entitlement` vector whose R is not signature-valid or whose inputs cannot be obtained. A runner verifies R through step 6 of 10.1 with its own codes, then takes L by following R's `inputs` through `receipts` and `manifests` as step 7.5 obtains them (10.3), then K from the `env` of the host of R's `cell.ns`. In a `licence` vector, `declarations` are given directly, as a key document's member would be (9.2), except that `{}` stands for none, which a key document writes by omitting the member; its names are not checked against `fn`'s host, and a name other than `fn` never matches. An implementation may check them by 9.2 or not; no vector depends on it. Since `spec-0.4.3` a valid `keys` vector whose document has declarations carries them as the output `declarations`; the vectors of earlier revisions have none, and their files are unchanged.

`canonical` is the canonical byte string as UTF-8 text. It may contain U+2028 and U+2029, which some JSON-lines tools treat as line breaks. `key_ids` are in document order. Receipt vectors built by hand (the Ed25519 strictness vectors) have no `keypair`, because their keys have no seed.

**Computed receipts of `formula-eval` and `excel` vectors.** `receipt_hash` is the hash of the receipt the reference evaluator signs for the cell, built with these conventions: `computed_by` `mesh.example.net#cd42547c321bfc08` (the key of seed SHA-256 of `datumesh formula test key: mesh.example.net`, valid from `2020-01-01T00:00:00.000000Z`); `issued` the later of the receipt's `asof` and `2020-01-01T00:00:00.000000Z`; `licence` `CC0-1.0`; `summary` `Computed by the Datumesh formula reference evaluator.`; `publisher` the cell's namespace; `valid` the cell's valid-time arguments; `cell` the requested cell with the function hash of its descriptor; `type` and `value` the result; `inputs` the vector's `lineage`; `tx` and `asof` the vector's `tx` and `receipt_asof`. The stored receipts of a vector's `world` are signed by the key of each host's seed, SHA-256 of `datumesh formula test key: <host>`. An `excel` vector's function is the descriptor `{"code": {"body": <body>, "lang": "formula"}, "inputs": <the derived inputs>, "signature": <signature>}`. These conventions predate licence inheritance (8.5) and are kept, since every hash stays as it is: a computed receipt of a world whose stored receipts carry `CC-BY-4.0` carries `CC0-1.0` by this convention, and the entitlement check (10.3) would answer it not entitled (`licence_mismatch`), which is not a verification result. A `formula` vector's `returns.unit` is the checker's unit text: atoms in ascending order, with `^exponent` when it is not 1 (`arg:base^-1 arg:quote`), `1` for none, and `a bare number` for a body whose unit is a bare literal's.

A `recompute` object stands in for what step 7 obtains. It has these members:
- `descriptor`: the descriptor offered for `cell.fn_hash`, as a JSON value; when absent, the descriptor is unavailable (`E_FN_UNAVAILABLE`). It is never text to parse: a JSON string here is a string value offered as the descriptor, even when it holds a descriptor's text, and like `null` it does not hash to `fn_hash` (`E_FN_HASH_MISMATCH`, 10.1 step 7.1). Only an absent member means unavailable;
- `inputs`: a map from receipt hash to the input receipt's JSON text (slice members included); a hash with no entry is unavailable. Entries are always JSON strings; an entry that is not a string is a malformed vector;
- `manifests` (since `spec-0.4.0`): a map from slice entry to the manifest's JSON text; an entry with none is unavailable;
- `lineage` (since `spec-0.4.0`): the `inputs` entries the evaluation read, for 7.6's supersession check; absent, no check is made. Vectors hold only entries; 7.6 says what a verifier does with anything else;
- `value`: the typed scalar that evaluating the function gave, compared in 7.6. When absent, evaluation is unavailable: once 7.1-7.5 pass, the result is success at level `signed` with `E_EVAL_UNAVAILABLE` reported, and such a valid vector has `level: "signed"` and `code: "E_EVAL_UNAVAILABLE"`.

In an `env`, `status` is an integer HTTP status written without fraction or exponent, or the string `"error"`. Only the integer 200 is a retrieved document: any other value, including the string `"200"`, and an `https` object without `status`, is a failed retrieval (`E_KEY_UNAVAILABLE`, 9.3), as the vectors `invalid/keys-status-string` and `invalid/keys-status-missing` show.

A failed verification reports only its code. Whether a library also returns the receipt hash when it could compute one is the library's choice, and vectors do not record it. Inputs are deliberately not canonical: member order is reversed, and there is whitespace and escaping. A valid receipt vector's expected verification result is success at `level`, with `code` when given (`E_EVAL_UNAVAILABLE`, or `E_INPUT_SUPERSEDED` when `recompute` has a `value` and a `lineage`; a library reports no code otherwise); an invalid one's is `error`. A runner whose interface reads a string as JSON text passes a vector's `descriptor` as its JSON serialisation. `code` is the only output that names a code on success, and it is never `error`'s. Keypairs come from fixed seeds and Ed25519 is deterministic, so `tools/gen_vectors.py` reproduces every file byte for byte.

The `env` for a host is `{"https": {"status": 200, "body": "<text>"}}` for a retrieved document, or `{"https": {"status": <other status>}}` or `{"https": {"status": "error"}}` for a failed retrieval. A host absent from `keys` behaves as `{"https": {"status": "error"}}`, and so does a `keys` or `mesh` member absent from a `mesh` vector's `env`. In a `mesh` vector, the mesh document's `env` follows the same status rule, with `E_MESH_DOC` in place of `E_KEY_UNAVAILABLE`.

The JSON Schemas under `schemas/` describe the shapes; where a schema keyword (`uniqueItems`, `maxItems`, a pattern) would reject an input that this document assigns another code, this document governs. In a cross-check, a runner that does not implement a kind of vector (a verifier library, for the kinds `formula`, `formula-eval`, `excel`, `decimal` and `call`) prints `{"id": …, "error": null, "skipped": "<kind>"}` for it, and is not compared on it (`crosscheck/README.md`).

How a mesh reads the `formula-eval` and `excel` vectors (each against an isolated mesh holding its world alone; `invalid/formula-eval-depth` and `invalid/formula-eval-budget` evaluator-only) is noted in the repository's `README.md`, under "Test vectors" (since `spec-0.4.3`); no vector carries a field for it, and `vectors/` holds group directories of vector files only.

The vectors use reserved example domains (`example.org`, `example.net`, `.example`, and since `spec-0.4.3` `local.invalid`) for everything signed. `tools/gen_vectors.py` (with `tools/gen_formula.py` for the kinds of `spec-0.4.0`) reproduces every file byte for byte.

## 12. Security considerations

- **Ambiguity is the attack surface.** Two encodings of one object would give one receipt two hashes, or let a signature cover something other than what is shown. Every rule above exists to make the canonical form unique. Implementations MUST reject, never repair.
- **Duplicate JSON members** are the classic signature-confusion bug: one parser takes the first, another the last. They are rejected at parse time.
- **Trust.** A valid signature means only that the key holder said it. A verifier chooses whom to trust (typically the publisher for stored cells, or anyone for recomputed cells, since recomputation does not depend on trust).
- **Key retrieval** is as trustworthy as the Web PKI. Verifiers MUST validate the TLS certificate and MUST NOT follow redirects.
- **Revocation** is by shortening `valid_to`. There is no other revocation list.
- **Text in summaries and strings** may contain bidi controls and confusable characters. Display it as data.
- **Blob content** is untrusted until step 7.7 passes. Check the length before downloading or hashing more than that many bytes. Do not let the media type override what a client would otherwise do with the bytes: it is the publisher's claim.
- **Job ids are capabilities** (5.5): anyone holding one can fetch the result while it is kept. A mesh draws them from a cryptographically secure generator, serves job URLs only over TLS (or, for an unrooted mesh, on a loopback address, 9.6), and applies the `/cell` licence rules at them; a client does not log or share them.
- **Pins name functions, not trust** (5.1, 5.8). A pinned answer is checked like any other: the receipt's cell, and so its `fn_hash`, must be the one asked for. Pinning an old function does not make its answers current; `asof` still says as of when.
- **Mesh documents are unsigned** (9.6). They are authenticated by TLS for their host only, which is why every URL in one must be on that host. An unrooted host's loopback URLs (since `spec-0.5.0`) have no TLS: they are reachable only from the machine itself, and are trusted as far as the local machine and the out-of-band key document are.
- **Licences are statements, entitlement is policy** (8.5, 10.3). A receipt's licence is its signer's statement. The entitlement check says whether it follows from the input receipts and the publisher's declarations, which are as trustworthy as the key document that carries them (TLS, for the publisher's host). It changes nothing about a receipt's validity, and it cannot hold a value once someone has read it: protection is strong for what stays a cell and weak at the moment of reading.
- **Unrooted receipts** (2.5) verify only against a key document supplied out of band. Whoever supplies it vouches for the key; a client should accept one only from the machine or party it trusts for that unrooted host.
- **What a mesh says about classes is its statement** (16.7-16.9): `resolved`, `shadows` and describe answers are unsigned, like envelopes. A class descriptor, by contrast, is hashed: a client that pins a class hash, or checks a describe answer's descriptor against it, relies on no mesh.
- **Hosts of plain files** (9.10, since `spec-0.7.1`): the files document, the index files and the catalogue are unsigned, authenticated by TLS for their host only, like the mesh document. A rewritten or stale files host can hide a version, a binding or a close, but cannot forge a receipt: every receipt verifies by section 10 with the key document alone. A reader says "as published", with the newest `tx` it saw, since it cannot know that the files are current.
- **Listed results** (16.8, since `spec-0.7.1`) are the listing mesh's statement that another host publishes a name; `mesh` must be the origin of that name's host, so a listing cannot send a client to a third host, and the name's receipts are verified against its own host's keys.
- **Envelopes are unsigned.** TLS authenticates the mesh, not what it says. `stale`, `superseded_by`, `verified`, every non-`ok` outcome, and the currency that `ok` asserts are the mesh's claims, and a mesh can lie about them or omit them. In particular, a mesh can serve an outdated receipt as `ok`: the client checks only that its `asof` is at or before the requested one. A client that needs a newer value asks with a later `asof`, or asks another mesh.

## 13. Decisions and rationale

Every choice this specification makes where its brief left room, with the main alternative considered.

| # | Choice | Alternative not taken | Why |
|---|---|---|---|
| D1 | Numbers are decimal strings with one spelling; non-canonical spellings rejected | Normalise `1.50` to `1.5`; allow exponents | Rejecting means no verifier ever decides what a trailing zero meant; 128 characters cover all realistic magnitudes without exponents. |
| D2 | Instants have microsecond precision | Milliseconds | Matches database `tx` precision exactly; fixed width keeps string comparison chronological. |
| D3 | Leap seconds rejected | Accept `:60` | POSIX time cannot represent them; smearing makes them ambiguous. |
| D4 | Strings NFC-checked (not normalised), code points pinned to Unicode 15.1 | NFC under "the verifier's Unicode version" | Only a pinned repertoire makes NFC validity permanent across Unicode versions. |
| D5 | No null anywhere | Null as "unknown" | Absence is no receipt; null would add a sixth type in disguise. |
| D6 | Typed values in JSON (`{"type","value"}`), types not in URIs | Untyped JSON values with types from the signature; type sigils in URIs | Hashes commit to types so a verifier can check canonical form offline; URIs stay readable and get types from the signature the resolver fetches anyway. |
| D7 | Slices written explicitly as `*` (JSON `"*"`) | Slice by omitting the argument | Omission stays an error, so typos and future optional arguments cannot silently become slices. |
| D8 | `asof` last in URIs, not sorted with arguments | Sort `asof` with the arguments | It is protocol-level, not an argument, and the brief's grammar puts it last. |
| D9 | `asof` and the `dm_` prefix reserved as argument names | Reserve only `asof` | Leaves room for protocol parameters without breaking existing cells. |
| D10 | Lowercase-only names, A-label IDNs; rejected not folded | Case-fold | Folding is normalisation; DNS is case-insensitive but hashes are not. |
| D11 | Receipt has `proto` and `issued` beyond the brief's list | Exactly the listed members | `proto` lets a future version coexist; `issued` is needed for key rotation when `asof` is historical. |
| D12 | `computed_by` is `<host>#<key id>` | Bare key id | A bare key id cannot be looked up without a global registry. |
| D13 | Receipt hash and signature over the same bytes (receipt minus `sig`) | Sign the hash | One canonical payload; re-signing keeps the hash. |
| D14 | `inputs` are sets: sorted, unique; same for descriptor inputs | Ordered lists | Lineage is a set; order would be a second spelling. |
| D15 | Keys only from the HTTPS key document; every retrieval failure, 404 included, is `E_KEY_UNAVAILABLE` | DNS TXT as a fallback (removed in `spec-0.1.1`) | One Web-PKI-authenticated path; nothing to downgrade to. |
| D16 | Keys published per DNS host, covering its path namespaces | Per-namespace key files | `/.well-known` exists only at an origin's root (RFC 8615). |
| D17 | Computed `tx` = latest input `tx`; every input receipt's `asof` is at or before the receipt's `asof`; by signing, `computed_by` asserts each input was its cell's latest version as of the receipt's `asof` (revised in `spec-0.3.0`) | Until `spec-0.2.1`: every input receipt shares the receipt's `asof`. Also `tx` = evaluation time | A stored input is signed by its publisher at its own `asof` and cannot be re-signed by anyone else, so a computed cell with two stored inputs published at different times could never satisfy the old rule. Recomputation stays deterministic and checkable given the inputs, which `inputs` pins by hash; their currency is the signer's assertion, which no verifier could check under the old rule either. `tx` = latest input `tx` is kept: it is when the value became knowable. |
| D18 | "Declared inputs" in the function hash = names of functions it may read | Declared arguments | Arguments are already in the signature; dependencies are what the brief's third component can add. |
| D19 | Descriptor `code` is `{lang, body}`; `stored` for stored functions | Hash of external source | Self-contained hash input; languages defined later. |
| D20 | Licence: one SPDX identifier or `https://` URL, not an SPDX expression | Full SPDX expressions | Brief says identifier; expressions add a grammar to canonicalise. |
| D21 | Signed test data uses example domains, not real publishers | Use `ecb.europa.eu` | Vectors must not look like statements by real organisations. |
| D22 | Verification uses libsodium-strict Ed25519 | ZIP-215 permissive rules | Honest signatures verify either way; strict rules reject malleable edge cases. |
| D23 | `returns` stays a bare type name except for `number`, which is `{"type": "number", "unit": …}`; argument declarations gain `unit` only for numbers | `returns` always an object | Always an object would change the hash of every descriptor, including those with no number, and of every receipt pinning them, for no gain. As it is, a descriptor with no number member is byte-identical to `spec-0.1.1`, and each meaning still has one spelling. |
| D24 | The unit is part of the signature, inherited by receipts through `fn_hash` | A `unit` member in each receipt | A unit is a property of the function, not of one answer. Putting it in the hash of the function makes it impossible for two receipts of one function to disagree, and leaves the receipt format unchanged. |
| D25 | A closed list of unit strings (`units.md`), compared byte for byte | UCUM, a grammar of unit expressions with its own canonical form | UCUM can express everything, but needs a parser and canonicaliser of its own, and gives `kWh` several spellings. A short list cannot disagree with itself; additions come with spec revisions. |
| D26 | Units may reference a string argument (`{"arg"}`), and rates are `{"of", "per"}` objects | Fixed units only, which means one function per currency pair; or rate strings like `USD/EUR` | A generic `fx_rate(base, quote)` or `convert(amount, base, quote)` has units that depend on its arguments. A reference keeps them one function each. A single object form for rates avoids a second spelling and any parsing. |
| D27 | Blob is a scalar `<sha256>:<length>:<media type>` | A blob object type; a URL; a multihash | It keeps "scalars only" and fits wherever a string fits: URIs, arguments, values. The content is addressed by hash, so any host can serve it. |
| D28 | Staleness, supersession and trust live in an unsigned response envelope | New receipt members | Receipts already signed stay byte-identical and verifiable. These facts change after signing and are the mesh's claims, not the signer's. |
| D29 | `trust: primary` is defined from the receipt (signer's host = namespace's host, no inputs), and a mesh must use it exactly then | Let the mesh choose its label freely | A client can check the one label that is checkable. |
| D30 | One code, `E_ENVELOPE`, for every envelope rule | A code per envelope rule | An envelope is not hashed or signed, so a client needs to know only that the mesh's statement is malformed. Receipt failures inside it keep their own codes. |
| D31 | A client binds an envelope's receipt to its request: the same cell id, and, when an `asof` was asked for, a receipt `asof` at or before it, for `ok` and `stale` alike. `ok` asserts the receipt is the cell's latest version known as of the requested `asof`; `stale` does not, and carries `age_seconds` (revised in `spec-0.3.0`) | Until `spec-0.2.1`: an equal `asof` for `ok`, at or before for `stale`. Also: trust the mesh to answer the question asked | Without the binding, a mesh can answer any request with any valid receipt. It needs nothing in the receipt or the envelope, only what the client already knows. An equal `asof` forced a newly signed receipt for every distinct `asof` requested, so no receipt was reusable, and a publisher's own receipt could never be `ok` for an explicit `asof`. A receipt's value stands until the next version, so one receipt answers every later `asof` up to it. What `ok` adds over `stale` is the mesh's assertion of currency, which a client could not check under the old rule either (it could check only the equal `asof`, which says nothing about later versions). |
| D32 | Malformed requests are `bad_request` (HTTP 400) carrying a URI parse code; `error` (5xx) is for the mesh's own failures | One `error` outcome for both | A client should not retry its own mistake, and should know which part of the URI to fix. |
| D33 | A publisher of a stored receipt SHOULD set `asof = tx`. An issuer of a computed receipt SHOULD set `asof` to the latest of its input receipts' `asof`s, the start of every name binding it relied on, and every explicit transaction time it read; for an asof-dependent function, the evaluation asof (8.2; revised in `spec-0.4.0`) | Input `asof`s only (`spec-0.3.0`); let an input's `asof` exceed the receipt's | Each version of a computed cell has one canonical receipt, immutable and cacheable, that recomputes at its own `asof`: a binding that began later, or a time read explicitly, would otherwise make the receipt untrue as of its `asof`. The `spec-0.3.0` rule was incomplete, not wrong. Both rules are SHOULD only: verification does not check them. |
| D34 | A verifier that cannot evaluate a function reports `E_EVAL_UNAVAILABLE` with success at level `signed` (10.1 step 7.6) | Fail the receipt, with `E_FN_UNAVAILABLE` or `E_VALUE_MISMATCH`; or say nothing | Neither existing code says what happened: the descriptor was found, and nothing was compared. Failing would turn a signature-valid receipt invalid for a reason that is the verifier's, not the receipt's. Saying nothing would hide that recomputation did not happen. |
| D35 | A null descriptor, or one given as a value that is not the descriptor, is a descriptor offered and fails the hash check; only obtaining nothing is `E_FN_UNAVAILABLE` (10.1 step 7.1) | Treat `null` as absent | There is no null value (3.6): absence is expressed by absence. Reading `null` as "none" would give one input two meanings depending on the implementation. |
| D36 | `lang = "formula"`: a body is one expression; the grammar is a PEG with longest-match tokens | A general language; an LR grammar with precedence declarations | The brief; a PEG cannot be ambiguous, and the ordered choices only separate valid from invalid readings |
| D37 | Qualified names are one token beginning with a DNS name (so with a dot); aliases need `@` | Bare aliases resolved by scope | `x/f(y)` stays a division; meaning never depends on what is in scope |
| D38 | Built-ins and keywords case-insensitive, printed lowercase | Lowercase only | Excel users write `SUM`; the stored body is the printed form, so hashed data has one spelling |
| D39 | `-a^b`, `a^b^c` and comparison chains are rejected | Follow Excel (or mathematics) | The two traditions disagree; rejecting is the spec's rule for two readings |
| D40 | Bare ISO dates and canonical instants are literals | `date("…")` or a sigil | Matches the URI and the decision log; only a subtraction nobody writes without spaces is lost |
| D41 | Number literals must be canonical (3.1) | Accept `1.50`, `1e3` and normalise | One spelling in source and body |
| D42 | The function hash covers the printed canonical AST as `code.body`; a non-canonical body is rejected; the AST hash is a test artefact | Hash the AST JSON as the body | The body stays readable; one AST, one body, one hash |
| D44 | `inputs` is derived from the body and must equal the derived set | Declared by the author | The brief |
| D45 | Decimal: exact then round half-even to 34 digits per operation; every intermediate within the 128-character canonical form; no negative zero | decimal128's exponent range for intermediates | Fewer behaviours to reproduce; nothing outside the canonical form could be returned anyway |
| D46 | Integer exponents exact then rounded once; `sqrt`, `exp`, `ln`, non-integer `^`, `sin`, `cos`, `atan2` by named 40-digit algorithms with fixed term counts, then half-even to 34; the algorithm wins over correct rounding; `stdev` uses `SQRT-T40` | Integer exponents only and correctly rounded `sqrt` (the memo); correctly rounded results for everything | Correct rounding of transcendental functions has no bounded algorithm every evaluator can match; a fixed algorithm is deterministic and testable to the last digit |
| D47 | Units as atom-exponent maps over `units.md` symbols and argument references; listed composite symbols are atoms | A unit grammar (UCUM) | D25 stands; the algebra exists only at define time |
| D48 | Bare literals take their context's unit in `+ - <` and are dimensionless in `* /`, except against scaled ratios | Bare literals always `1` | `amount > 0` must work; `1 + r_percent` must not |
| D49 | `degC` is affine | An ordinary unit | `units.md` says it is a temperature, not a difference |
| D50 | Extent is an optional per-argument `extent` member; stored functions' extent is their recorded cells | A signature- or descriptor-level member; extents from another function | No existing hash changes; the descriptor keeps three members; function-defined extents wait for classes |
| D51 | An open or non-enumerable range argument over a non-stored function without an extent is refused at define time | Refuse at run time | The brief; stored histories are limited by fuel instead (decision log) |
| D52 | Members are ordered by key tuple, open arguments in name order | Source order | Independent of how the read was written |
| D53 | A slice entry is `slice:<slice id>:<members hash>`; the slice id is the id of the slice object (4.4 with range objects); the members hash is over the sorted member receipt hashes | No separators; an object entry; a Merkle root | Sorts after plain hashes, self-describing, one string; Merkle can come later as another prefix |
| D54 | Manifests `{members, slice}` fetched by entry | Members inline in the receipt | Keeps receipts small; that is the point |
| D55 | New code `E_SLICE_MEMBER` for a member outside its slice | Reuse `E_INPUT_UNDECLARED` | A different lie, which a reader should be able to tell apart |
| D56 | Lookups take the metric from the argument type, work along one dimension per group, and a bound narrows the recorded slice | A separate "group by"; read whole slices | Real-time aggregates at a cadence become one bounded slice per cell |
| D57 | No cell reads inside lambdas; slices join on equal open argument names | Per-member reads | Per-member reads would bring back the 4,096-entry problem |
| D58 | Evaluation faults give no value: `not_covered`, with the fault code in the envelope's optional `fault` member; `otherwise` catches only slice-proved absence; the faults are a closed list (15.12), since `spec-0.5.0` with `E_FORMULA_KEY` and `E_FORMULA_DISPATCH_KEY` | Excel-style error values; catch everything; an `error` envelope | There is no null; only slice absence is in the lineage; a fault is a property of the cell, not a failure of the mesh, but must not look like missing data |
| D59 | `asof()` is the evaluation asof; an asof-dependent receipt's `asof` is the evaluation asof, and it is not reused for other asofs | Forbid `asof()`; choose `asof` from inputs | The receipt must recompute at its own `asof` |
| D60 | `first_known`, `last_corrected`, `superseded` deferred to the standard library | Built-ins now | Expressible over `versions`; built-ins are hard to change |
| D61 | Calendars are slices; weekends a parameter | A built-in holiday table | Data is cells: lineage, versions, licences |
| D62 | `E_INPUT_SUPERSEDED` (7.6) is success at level `signed` with the code, raised when the resolver's lineage replaces an input by a later version of the same cell or slice | A failure; a bare `E_VALUE_MISMATCH` | The receipt is historical, not wrong (D34's reasoning) |
| D63 | Normative fuel table | Implementation-defined fuel | Two evaluators exhaust a budget at the same point; vectors can state fuel |
| D64 | Positional arguments bind by an optional, hashed `signature.order` listing every argument once; formula descriptors always carry it; positional before labelled; a positional read of a function without `order` is refused at define time; the canonical AST is labelled | Ascending name order; a required `order`, which would change every descriptor and receipt hash; positional arguments only for one-argument functions, or labels only | Authors and readers expect the declared order; optional means no existing hash changes; classes (1.3b) reuse it for key tuples |
| D65 | `haversine` on a 6371008.8 m sphere, to the millimetre; `ellipsoidal_distance` reserved | Ellipsoidal (Vincenty, Karney) now | The user's decision: one simple, fully specified metric first |
| D66 | Radians are dimensionless; `deg` is a listed unit; `sin`/`cos` accept both | A `rad` unit | SI treats the radian as dimensionless; `atan2(…) * r` then stays a length |
| D67 | Argument reduction uses 60-digit constants with an exact product | 40-digit constants throughout | A 40-digit pi loses up to six digits of `sin` near large multiples of pi; the reduction is one exact step |
| D68 | A ninth outcome, `pending` (202), with an unguessable `job` (at least 128 bits), `estimate_seconds`, a required `poll` and the echoed request; the job's result is bound to the original request; an unknown or expired job is `bad_request` with `E_JOB_UNKNOWN`, kept at least 300 s after it is first served (`spec-0.4.1`) | Hold the request open; `Location` and `Retry-After` headers only; bind the result to the job URL; `not_covered` for an expired job | The user's decision. Long evaluations need an answer before they finish; a job URL names no cell, so only the original request can bind the result; an expired job says nothing about the cell |
| D69 | A separate mesh document `/.well-known/datumesh-mesh.json`, agreeing with the key document on `host` and `proto`, every URL on its own host, unknown members ignored; `E_MESH_DOC` in cross-mesh resolution only (`spec-0.4.1`) | Endpoints in the key document; fixed paths only | The user's decision. The key document every verifier reads stays as it is; a verifier never needs the mesh document |
| D70 | Pinning by hash (`spec-0.4.2`): `name@<fn_hash>(args)` in a call, `fn_hash=` in the URI after the arguments and before `asof`, `fn_hash` reserved as an argument name, the hash echoed in envelopes; a pinned read is a request form, not a body form | `fn_hash` sorted among the arguments; a `dm_fn_hash` parameter; the pin in the path (`fx_rate@<hash>`); pinned reads in bodies | The user's decision. The parameter matches `asof`'s treatment; reserving the name (no function or vector uses it) removes the ambiguity; bodies keep resolving through bindings, so no AST, hash or lineage rule changes |
| D71 | A fourth trust value, `computed`: the mesh evaluated and signed the cell itself, and serves what recomputation needs; `verified` stays a second party's recomputation (`spec-0.4.2`) | Keep `verified` for a mesh's own evaluations | The user's decision. `verified` must mean someone other than the signer checked the work; a client that names the host it asked can check which applies |
| D72 | The slice endpoint answers pages of member envelopes in key order, paged by key with an opaque `next`; `/cells` answers an array of `{envelope, status}` in request order, or one refusal (`spec-0.4.2`) | A bespoke slice row format; batch items without status; `error` statuses derived from the outcome | The user's decision. Members bind as cells do; per-item status keeps an `error`'s exact 5xx |
| D73 | `E_SLICE_AT_CELL` (`bad_request`) and `E_NAME_UNBOUND` (`not_covered`, carried in `error`); jobs kept while the mesh runs; answers for a past asof immutable, a backdated correction seen at a later asof; one manifest path; an optional `versions` endpoint (`spec-0.4.2`) | `E_PARSE_URI` for a slice at `/cell`; `bad_request` for an unbound name; invalidating cached past answers | The user's decisions. An unbound name may be bound later, so it is not the request's fault; a past answer stays true for what was known |
| D74 | `text_of(blob)` for `text/plain` blobs, the content from the resolver by SHA-256 (`E_FORMULA_BLOB_UNAVAILABLE`, the evaluator's failure, when it has none); `remove_chars(text, chars)` on NFC code points (`spec-0.4.2`) | Any `text/*`; a charset parameter; the content as an input entry; general `substitute` | The user's decision 3a. A media type here carries no charset, so only `text/plain` is declared UTF-8 text; the hash already fixes the content, so lineage is unchanged; consonantal Hebrew is `remove_chars(text_of(v), <points and accents>)` |
| D75 | A computed receipt's licence is the strictest of its inputs' licences: three open tiers, within tiers 1 and 2 the identifier listed last, two restricted licences refused, a restricted licence only where the publisher declared it for the function, open at `issued`; a share-alike licence with a different share-alike licence or with any restricted licence refused (`share_alike_conflict`), declared or not (revised in `spec-0.4.3`, before its release); a refusal is `unlicensed`, with no new code; stored receipts unaffected (`spec-0.4.3`) | Before the revision: the strictest ancestor wins without exception, so a declared restricted licence wins over share-alike ones too. Also: the derived publisher declares the licence, and the system only warns | The user's decision ("the strictest ancestor wins", decision log). Safe by default, and it makes the clean room enforceable at cell level; a warning is not a rule a mesh can be held to. A receipt carries one licence (D20), so two licences that each demand to be carried alone cannot both be honoured. Revised for the share-alike case (the user's answer of 2026-11-04): share-alike requires the result to carry it; a restricted licence forbids that; no single licence satisfies both |
| D76 | Declarations in the key document: the optional `declarations`, a function name under the document's host to dated licence entries, closed with `valid_to` and never removed; anything malformed rejects the document (`E_KEY_DOC`); at most 64 names and 16 entries; an empty array or object rejected; the entitlement check separate from verification, with named reasons (`spec-0.4.3`) | In the mesh document (9.6), which verifiers never read; an undated list; empty arrays allowed | The user's decision. Every verifier reads the key document, authenticated for the publisher's host; dates let a receipt be judged by what was declared at its `issued`, as keys are dated for it. An empty array declares nothing, and would be a second spelling of an absent name |
| D77 | Unrooted namespaces are names under `.invalid` (RFC 2606, RFC 6761): ordinary signed receipts that verify only where the key document is reachable; a rooted function may not read them (`spec-0.4.3`) | A bare `local` namespace with unsigned receipts | The user's decision. `.invalid` never resolves, so it cannot be anyone's real host; `local.invalid` already passes 2.1, so neither the grammar nor the receipt format changes, and there is one receipt format |
| D78 | A new code, `E_FOREIGN_UNAVAILABLE`, outcome `error` with HTTP 502 and a required `detail` (`offline`, `network`, `dns`, `tls`, `timeout`, `refused`): a cell of another mesh that could not be reached; a resolution and envelope code, never a verification result (`spec-0.4.3`) | `E_INPUT_UNAVAILABLE` or `E_EVAL_UNAVAILABLE` in a 5xx; `not_covered`; a free-text detail | The user's decision. A client, or an agent, must tell "that mesh is unreachable from here" (retry later, or go online) from a failed evaluation and from a cell with no value; `not_covered` would state that the cell has no value. 502 is HTTP's own status for a gateway whose upstream failed, and a closed `detail` list can be checked |
| D79 | For an unrooted host, mesh-document URLs (`bindings` included), `poll` and `next` may be loopback `http://` URLs (`127.0.0.1`, `[::1]`, `localhost`, an optional port), all on one origin; rooted hosts stay https-only; the key document is never fetched over loopback (`spec-0.5.0`) | No exception, local tools using the address they connected to; a separate local document format | The user's decision B3 b. A local resolver serves on a loopback address, and its unrooted name never resolves; one exact list of loopback spellings keeps the check strict, one origin keeps a document from pointing at two local servers, and the key document stays out of band, so loopback is never a path to keys |
| D80 | `E_UNROOTED_INPUT`, define's code for a rooted function reading an unrooted one, checked after the name and the descriptor; in 10.2's table with step "define", never a verification result; a vector kind `define` (`spec-0.5.0`) | A typed library error only; a define envelope invented now | The user's decision (S1 a). The refusal needs one name every implementation reports; define has no answer format yet, so the code is listed and tested without an outcome or status |
| D81 | `E_NAMESPACE_SUSPENDED`, a write refusal for a namespace whose host's key document cannot be validated; suspension blocks writes and never reads, verification, serving existing receipts or the key document; the schedule and failure count are the mesh's policy (`spec-0.5.0`) | A verification failure; withdrawing the namespace's receipts; a normative validation schedule | The user's decisions. Receipts already signed stay true statements, so suspension can only stop new ones; what counts as failing validation is operational, not protocol. Amended in `spec-0.5.0` (Q13 c): a cross-mesh import refused for a suspended source namespace is answered `not_covered` with `E_NAMESPACE_SUSPENDED`, the only read answer carrying the code; rejected: an `error` envelope (suspension is not a failure), or `not_covered` with no code |
| D82 | A class descriptor is a third hashed object (`keys` with types and `order`, `methods` from name to function hash, `steward`; optional `parent`, `final`, `open`, `maps`, `inverse`, `extent`, `implements`); the author writes the class's own members and define flattens them onto the parent; the flattened descriptor, `parent` kept, is hashed; optional members are absent, never empty (`spec-0.5.0`) | Hash the descriptor as written, resolving the parent at each read; keep `final: false` | The user's decision (the class hash over the flattened descriptor). A flattened descriptor reads alone, and naming the parent's hash keeps a child's hash until it is defined again; one spelling for absence, as for `valid_to` |
| D83 | Key normalisation is a canonicality check from a closed list (`none`, `upper_ascii`, `nfc_strict`, `arabic_skeleton`, `hebrew_consonantal`, `greek_unaccented`), each defined by the code points it forbids; the Hebrew set is `remove_chars`'s (`spec-0.5.0`) | Normalise input to the canonical form; rules by reference to external libraries | The user's decision: reject, never repair (the spec's first rule). Code-point sets are exact and need no data beyond Unicode 15.1 |
| D84 | An object key travels as one canonical string: the full class name, keys labelled in ascending name order without spaces, literals in their lexical forms, class-typed keys nested unquoted (`spec-0.5.0`) | Positional keys by class order; a JSON object; the class hash in the encoding | Labels make the string decodable without the class descriptor, and sorting gives one spelling; the hash would pin a version of the class, but an object is its key tuple |
| D85 | Function descriptors gain optional `classes` on string arguments and returns, and `default: "asof"` on date and instant valid-time arguments, checked with existing codes (`spec-0.5.0`) | New verification codes; class types as a seventh scalar type | No hash of an existing descriptor changes, and a verifier gains no code; an object key is a string as far as a cell is concerned |
| D86 | The method `m` of class `N` is the function `N/m`, bound with the class; a method call is sugar resolving to the plain read, the object's keys first; extension methods of other namespaces are called by their qualified names; key literals are strings in string positions only; `this` compiles to a plain read and `super` to a read pinned to the parent's hash (`spec-0.5.0`) | Methods as a new AST node; extension methods found by bare name through a registry; `super` resolving through the parent's name | The user's decisions (one cell, one cell id; `super` to the parent's function hash). A plain read keeps receipts, lineage and verification as they are; qualified extension calls cannot shadow or override, so ownership needs no registry; only `super` needs a pin, so pins stay out of other bodies |
| D87 | Bounded dispatch from `classes` on a string argument (or a returned key): the set is in the signature, the inputs list every method it could call, the evaluator checks the class and its method hash, verification is unchanged (`spec-0.5.0`) | A `dispatch` member of the descriptor; checking the method hash in verification | The user's decision (lineage records the hash called; verification checks it belongs to the set). With the methods' names in `inputs`, step 7.5's existing check bounds the set without a new verification step or code; recomputation re-runs the dispatch |
| D88 | The only default is the evaluation asof, compiled into the AST as `asof()` or `date_of(asof())`; bare names resolve through the alias map in requests only; the envelope's `resolved` records the canonical call, each resolution and the alias snapshot (`spec-0.5.0`) | Defaults resolved outside the AST; bare names in bodies | The user's decisions. A default in the AST is part of the hashed body and makes the function asof-dependent, as it is; bare names in bodies would make meaning depend on the alias map (D37) |
| D89 | `describe` answers for a class (the flattened descriptor and a method table) and for an object (its id, short id, call form, methods, `same_as` links), checked by a client (`E_DESCRIBE`); a short id is 12 hex digits of a cell or object id, ambiguity a `bad_request` with `E_SHORT_ID_AMBIGUOUS`; `same_as` a reserved method name (`spec-0.5.0`) | describe as free text; short ids of other lengths; `same_as` with equivalence semantics | The user's decisions. A describe answer repeats hashed data, so most of it can be checked; 12 hex digits are 48 bits, enough for a person to name one of millions of cells, and ambiguity is answered, never guessed |
| D90 | Shadowing is reported in the envelope's `shadows`; the reference-class nudge waits for define's answer format; neither affects verification; the envelope's `resolved` records short calls (`spec-0.5.0`) | Refuse a shadowing binding; put the nudge in an envelope now | The user's decisions (mesh behaviour, no verification effect). A mesh may legitimately bind its own class under a common name; saying so is enough, and a define answer is a later step (9.9) |
| D91 | Requests have no variables: every argument of a call, a receiver's key or a method's argument, is read by the declared type of its position, as a URI value is; an unquoted value is exactly one token of the dialect (a number, date, instant, period or word), anything else is quoted; quotes are optional and always allowed, and a quoted string is only a string; bodies are unchanged (`spec-0.5.0`) | Bare words in requests resolved as aliases or variables; quotes required for every string; any run of URI-safe characters unquoted | The user's answer (Q1). A request has nothing in scope, so a bare word can only be a value, and the signature already gives each position its type, exactly as it does for a URI. One token of the existing lexer is the narrowest unquoted form: it needs no new lexical rule, keeps every `spec-0.4.2` call and code (a quoted date stays `E_CANON_TYPE`, `1.50` stays `E_CANON_NUMBER`), and makes the characters that need quotes an exact set |
| D92 | Key normalisation is carried on the method functions: an optional `key_normalisation` on a `string` argument, absent meaning `none` (so `"none"` is `E_SCHEMA`); enforced on every read of the function, plain or method: `E_KEY_NORMALISATION` in a call, `E_FORMULA_KEY` for a literal at define and as a fault for a computed value at evaluation; define refuses a class whose methods' key arguments do not carry exactly its rules (`E_CLASS_METHOD`); extension methods are not required to carry them (`spec-0.5.0`) | Check the class's rule on method calls only (the plain read unchecked); a required member; a new code for the mismatch; refuse a computed key as the mesh's failure | The user's answer (Q6 b) and its taken answers. A method call and its plain read are one cell, so they must be checked alike, and only the function can say so; absent-means-none gives each meaning one spelling and changes no existing function hash; step 6 of 16.2 already checks key declarations, so `E_CLASS_METHOD` covers the rule; a computed key that is not canonical depends on data only, so it is a property of the cell, a fault, memoized like the others. An extension method's reads are governed by its own declarations, and the object's keys were checked by the class |
| D93 | The class member `lookup` names a method from a label to a key of this class: one `string` argument `label`, `"order": ["label"]`, returning `{"type": "string", "classes": [<this class>]}`, exempt from taking the keys first; checked with `E_CLASS_MEMBER`; a label enters a request only, as `N[label]` in a receiver position, read as of the call's `asof` (or the mesh's now); `resolved` records it with kind `lookup` and the snapshot `asof`; an unknown label or a class without `lookup` is `E_NAME_UNBOUND` (`spec-0.5.0`) | An alias table as a member of the descriptor; a reserved label argument (`dm_label:`) in the key list; labels in bodies; `label` as the resolution kind | The user's answer (Q10 a) and the recommended narrowest rule. A label has no object yet, so its method cannot take the keys; one string argument and a return of this class's key are all a lookup needs. Brackets add one form to requests and none to bodies, and cannot be confused with keys or labelled arguments; reading the lookup is a data read, so bodies would change meaning with the alias table (as D88 keeps bare names out of bodies) |
| D94 | At evaluation, a value outside the dispatch set (a malformed key encoding, a key of another class, or keys that are not its class's) is the formula fault `E_FORMULA_DISPATCH_KEY`, `not_covered` with `fault`; `E_FORMULA_DISPATCH` keeps its define-time meaning, and at evaluation only a method no longer bound to `<class>/m` (a binding changed since define), the mesh's failure (`spec-0.5.0`) | Answer 5 as first given: the mesh's failure, an `error` envelope; reuse `E_FORMULA_DISPATCH` as the fault | The user overruled answer 5. Which key a cell dispatches on is data: every evaluator decides it the same way, so it is a property of the cell, as a division by zero is; a new code keeps the define-time code's meaning and the closed fault list exact |
| D95 | One-way reads within a class work: a method reads another method of its class through `this` or an object, by name (`N/m`), not by hash; only mutual reads are excluded, since the class descriptor holds each method's hash and two functions cannot each be defined after the other (`spec-0.5.0`; amended, provisionally, by the class layer: a read by name needs no such order, so mutual reads are possible, and a circle is refused only when it changes no argument, 16.3) | Forbid every read between methods of one class; read by hash | The user's condition on answer 11. A read by name resolves through the binding of `N/m`, which exists once the method is defined, so a later method can read an earlier one; the vectors show it (fx_pair's `forward` reads `this.spot` and `this.rate`, and `spot` reads `this.rate`) |
| D96 | No backdating: a mesh refuses a binding whose start, or a declaration's `valid_from` or `valid_to`, is earlier than its clock at the write (9.7). An absent start is the write instant; future starts are allowed. The one exception is imported history of a namespace the mesh does not publish under, which is logged (`spec-0.6.0`) | Allow past starts with a warning; a verifier-side rule | An answer for a past asof is immutable (5.5). A backdated start would change an answer already given, and a store could not show afterwards that it happened. A verifier never sees the write path, so this is the mesh's rule, with no new code |
| D97 | `source`, an optional member of a stored receipt (only when `inputs` is empty), names where a relayed value came from: `name`, `url`, `retrieved`, and optionally `sha256` and `takeover`. It is hashed and signed with the receipt, and verification does not fetch `url` (`spec-0.6.0`, 8.1) | A separate relay record; a `source` on computed receipts; fetching `url` in verification | A relayed value is the publisher's statement and must be signed like every other member. A computed receipt already states its provenance in `inputs`. Fetching would make verification depend on the network |
| D98 | The trust value `relayed`: the publisher's host signed a stored receipt that has a `source`. `primary` now requires that there is no `source` (`spec-0.6.0`, 5.5) | Mark relayed receipts `primary` or `verified`; a new receipt version | A client must tell a publisher's own answer from a value the publisher took from another party, from the receipt alone. The release line for clients on older libraries is in section 14 |
| D99 | A request may carry a digit-led word (`2Chr`, `1e3`), a string in a string position, where the longest run is read first; a date followed by a letter is `E_PARSE_URI` (`spec-0.6.0`, 5.8, Appendix A) | Quote every such token; keep `E_PARSE_URI` for them | Book names such as `2Chr` are common in scripture. Quoted and unquoted spellings of one call denote one cell, and nothing that parsed before changes. Bodies are unchanged (D37) |
| D100 | Only publicly published functions require tests. A public mesh refuses a computed function with no tests; a private or local mesh never requires them; tests are not part of the descriptor or its hash; their format is the mesh's (`spec-0.6.0`, 7.2). The user's ruling, verbatim: "Only publicly published functions require tests" | Tests for every computed function; tests in the descriptor | A test is evidence about a function, not part of what it is, so adding or changing one must not change a hash |
| D101 | A whatif read answers with a `scenario` envelope: never signed, stored or served as a cell's value. Overrides replace cells by constants and add or remove members of a stored slice (`spec-0.6.0`, 5.9) | Compute scenarios into versions or receipts; a what-if that changes the stored value | An override is a hypothesis, not a statement of the signer. A receipt is the signer's statement; a scenario would carry a signature on something nobody claims |
| D102 | `solve`: a search over one `vary` cell for a value that makes `target` equal `equals`, within bounds and fuel, stated in `solved`; a mesh may refuse it with `E_WHATIF_UNSUPPORTED`; not found is `E_WHATIF_NO_SOLUTION`, a request fault (`spec-0.6.0`, 5.9) | A solver as a separate service; a fixed search algorithm in the spec | The search method is the mesh's; the value found is what the answer states. Not found is not a formula fault: nothing is wrong with the formula |
| D103 | A cycle error names its path and offers the fixes `asof`, `lag`, `step` and `solver`, in that order; the cycle check is keyed on the cell together with the instant it is read as of (`spec-0.6.0`, 5.5, 15.12) | A bare `E_EVAL_UNAVAILABLE`; a cycle check on the cell alone | The author needs the path to fix the model. Keyed on the instant, the feedback pattern (a rebind reading the old value at an earlier instant) is not a cycle |
| D104 | `describe` gives `tests` (four integers, covered at most branches) for a method and a function, and `source` (name, relayed_by, takeover) for a relayed function; all optional and checked with `E_DESCRIBE` (`spec-0.6.0`, 16.8) | Test results in the descriptor; the source only in receipts | A describe answer is the mesh's statement, unsigned, as the envelope is. Counts and sources belong with the function's page, not with its identity |
| D105 | A function answer: `describe` of a function name (`kind` `"function"`), with `fn_hash`, `args` and `returns`, checked against the held descriptor when the client holds it (`spec-0.6.0`, 16.8, `describe-function.schema.json`) | Describe functions only through their classes | A function published on its own needs an answer of its own, and its signature is checked the same way a method's is |
| D106 | A namespace segment after the host may be a DNS name (2.1), a label only: the grammar is `namespace = dns-name *( "/" segment )`, `segment = name / dns-name`; the last segment, a class name's last segment and a method name stay a `name`; the 64-character limit is for `name` segments, a DNS segment takes 2.1's 253, and the whole name keeps its 512; the host alone publishes the keys, decides rooted or unrooted and is the publisher (`spec-0.6.1`, 2.3). The user's answer, verbatim: "A namespace segment after the host may be a DNS name. It must contain at least one dot and follow the same rule as the host. The last segment, and class and method names, stay a `name`." and "The spec says a DNS name in a later segment is a label only. It gives that domain no authority and proves nothing about it. Authority comes from the first segment alone." | A DNS segment in the last position too; a segment that merely contains `-`; authority from the longest-suffix domain; a separate `relay` grammar | A relay of another organisation's data is best named by that organisation's own domain (`datumesh.com/relay/ecb.europa.eu/fx_reference`), and 2.1 already says what a domain is. Every existing name is still valid and unchanged. Authority stays with the first segment because it is the only one a key document can answer for (9); a later segment cannot prove anything about its domain, so a verifier never fetches for it |
| D107 | One `test_case` function per host, under the host itself: `<host>/test_case(function_hash, case) -> boolean`, `case` the first 16 hex digits of the SHA-256 of the test's JCS `{call, asof?, inputs?, expect}`. A test cell is the host's own statement with no inputs, so its trust is `primary`. Anyone may publish `<their host>/test_case` for a function they do not own, and a `false` one is an open counterexample, counted in `describe`'s `tests.counterexamples` with the mesh's own failing tests (`spec-0.6.1`, 7.3). The user's answer, verbatim: "One function per host, not per namespace. `<host>/test_case(function_hash, case) -> boolean`." and "The same name serves counterexamples. Anyone may publish `<their host>/test_case` for a function hash they do not own, and a false one counts as an open counterexample in `describe`." | One `test_case` per namespace; counterexamples as a separate function or a different trust value; the hash of the function name | One name per host is the narrowest convention that lets a function's tests be found from its hash alone. A counterexample is a signed statement like any other, and a counterexample from a stranger says only what the stranger says; the count is the mesh's statement, as the other counts are (D104). The shape of `inputs` stays the mesh's (7.2): the hash is of whatever JSON the test holds |
| D108 | `describe` of a function or a class gains the optional `publisher`: the host of its namespace, checked to be exactly that host; `find` results gain `publisher` and, for a relayed function, `source` (the domain), as separate members. A domain inside a name is never shown as the publisher. Additive: an answer without `publisher` is as valid as before (`spec-0.6.1`, 16.8, 9.6). The user's answer, verbatim: "`find` and `describe` show the publisher and the source as separate fields, so a domain inside a name is never read as the publisher." | A publisher that may be any DNS name; `publisher` in method entries and object answers; no check against the name | The check is what makes the member trustworthy to a reader that holds nothing: the answer already names the function, and its first segment is the publisher. Method entries and objects belong to a class that already states it |
| D109 | In a formula body, after a `/` a run containing `.` or `-` is a DNS segment only when a `/` follows it; the last segment is a name, as the `spec-0.6.0` lexer read it, so a `.` or `-` after it ends the name; a run followed by `/` that is not a name or a DNS name is `E_FORMULA_NAME` (`spec-0.6.1`, 15.2 L3, 15.3, 15.4) | A lexer that reads the longest dotted run and decides afterwards; a new formula code for a dotted last segment | A body whose reads were valid before lexes exactly as before: a read's last segment is followed by `(`, so a run with a later `/` cannot occur in it. A method call after a read, `).status()`, a subtraction and a division beside a read stay what they were. The code for a dotted run before `(` is the one the old rule already gave (`E_FORMULA_SYNTAX`: a qualified name that is not called) |
| D110 | `1-datumesh.com/relay/bank-x.example/rate(d: d)`, written without spaces, stays a read under the host `1-datumesh.com`, by the longest-match rule of hyphenated hosts (15.4); the subtraction is written with spaces (`spec-0.6.1`, 15.4). The brief's expectation that it subtracts is not taken: a host that begins with digits and a hyphen was a host before | Break the longest-match rule for hosts that begin with a number | Every existing body and vector keeps its result. The vectors state both readings (`formula/dns-segment-digit-hyphen-host`, `invalid/formula-dns-segment-digit-hyphen-host-unbound`, `formula/dns-segment-minus-left`) |
| D111 | `shares` and `pure` are units (`units.md`); a rate's `per` may be `shares`; a whole-unit argument reference may take a rate's resolved form `<of>/<per>`, split once at its single `/` on resolution only (3, 7.1, `spec-0.6.2`) | Money per share as a derived unit or as a spelling such as `USD/share`; a unit grammar; splitting a unit string in a signature | One unit list, compared byte for byte, serves filings as filed: `shares` and `pure` are the filed spellings. A rate with `shares` is the only per-share unit. A unit string is split only once, at resolution, where the split is unambiguous (no currency code has a `/`), and a listed literal such as `m/s` is never split. Every existing unit keeps its meaning and hash. Vectors: `function/unit-*`, `unit/arg-unit-*`, `invalid/unit-*` |
| D112 | `last_by(slice, by)` and `first_by(slice, by)` (15.7, 15.13): per group, the member of `slice` whose `by` value is the greatest or the least; `by`'s open arguments are the ordering dimension, joined as an inner join; a tie goes to the later or the earlier member in key order; fuel as for the two reads | A `latest_by` with a separate date argument; a lookup with an ordering bound; the author writing the join by hand | The brief's "latest by filing date" is one read of two slices, and the join's keys already say which members belong together. A `by` whose unit varies by member is `E_FORMULA_UNIT_UNKNOWN`, as `max` gives, not `E_FORMULA_UNIT` (which is the code of a bad unit suffix); a mismatched dimension is `E_FORMULA_JOIN`. Vectors: `formula/*-by*`, `formula-eval/*-by*`, `invalid/formula-*-by-*` |
| D113 | A named test cell `<host>/test_case(case, function, function_hash) -> boolean` (`function/test-case-named`), with `function` the full name of the function under test; the two-argument form stays valid and counts by hash; a three-argument cell counts for a function when both hash and name equal its own (7.3, 16.8) | Replacing the two-argument form (it would change a published descriptor and its hash); reading the name from the hash | A counterexample now says which function it is about, and one hash that stands for two stored functions of one signature no longer counts for both. The name is the signer's statement and is not checked from the case hash, so a mesh that publishes a named cell MUST set it. Vectors: `function/test-case-named`, `receipt/test-case-named-*`, `envelope/test-case-named-*` |
| D114 | A licence `public:<https URL>` (8.1) for information the source makes public for anyone to use under the terms at its URL, a tier of its own between public domain and attribution (tier 2, open, no declaration needed; 8.5). Public licences are compared byte for byte and the greatest is kept | A `public:` licence as restricted, so every public source would need a declaration; naming such sources with an SPDX identifier they do not have; treating them as public domain | Government open-data terms are neither CC0 nor a listed identifier, and they impose nothing beyond attribution, endorsement or fair-access conditions. Tier 2 keeps them open and below attribution, so a CC-BY input still wins as before. Tiers 3 to 5 are the old tiers 2 to 4 renumbered; outcomes are unchanged. Vectors: `licence/public-*`, `entitlement/public-*`, `receipt/licence-public*` |
| D115 | An inherited method reads the cell of the class that defines it: for an object of class `S` whose parent carries `m` with the same function hash, `S/m` denotes `D/m`, where `D` is the class that first gave `m` that hash, found through the parent hashes, each named by the class bound to it (16.3, K5). Binding `S` binds `S/m` only for `S`'s own methods, so the plain read of an inherited method is unbound (`E_NAME_UNBOUND` in a request, `E_FORMULA_UNRESOLVED` in a body); the object form is the way to reach it. **Breaking**: `formula/class-inherited` and `formula/class-inherited-plain` are rewritten, and a library before this round resolves the old way | Keep the subclass's name `S/m` for every inherited method, so each subclass binds every method it inherits and a method's cell is split by subclass | A computed method's body was defined with the definer's `this` (its keys are the definer's), so its cell is the definer's; and a method's memo and receipts are then shared between the classes that inherit it. Production's scripture classes have no subclasses, so no production cell changes, and the release needs the user's decision on a breaking version |
| D116 | Labels (K8, 16.1, 16.4, 16.7, 16.8): `label_fold` is the rule of a label, a function's `string` argument that names an object: a stored label is folded and a request's label is folded by the mesh, the one repair a request makes, for this rule only; a withdrawn label is a withdrawal of the lookup cell (amended by D123, `spec-0.7.0`), answered `not_covered` with `reason`; `""` is no key; `describe` of `N[label]` answers the object with `resolved` | Fold keys as well; refuse an unfolded request label; delete a withdrawn label's cell | A label is typed by people, so `[APPLE]` and `[apple]` name one object. Keys stay strict, so every key has one spelling (16.5). Withdrawal is a new version of the cell, so the history of a label stays in the mesh |
| D117 | An object answer may carry `extensions` (K9, 16.8): the functions that extend the object's class, as `{"fn", "fn_hash", "publisher"}`, ascending by `fn`, at least one; a function may extend a class from any namespace (the publisher is the host of `fn`, D108). Additive: an answer without it is valid | List the extensions in the class answer, or leave them to the catalogue | An extension is another namespace's function, and the object is where a client looks for what can be done with it; a class answer is the class's own statement |
| D118 | A request may chain methods (K10, 5.8, 16.6, 16.7): `N(k).m(a).n(b)` calls each method after the first on the key the one before it returns, a dispatch over the classes that method declares, read as of the asof; `resolved` gains one `chain` resolution per link, after the lookup and before the method. A link after a method that returns no key is `E_PARSE_URI`, and a link whose cell has no value is `not_covered` | A separate call for each link; a client composes the reads | A chain is the dispatch a body already writes (16.6), and one request names one cell; the chain is the same read, so its receipt and lineage are the last cell's |
| D119 | An unquoted run of digits and `-`, beginning with a digit, that no number, date or period lexer accepts whole, is a string in a `string` position (K11, 5.8): `0000320193`, `0000320193-24-000123`. Every other position keeps its code | Require quotes everywhere; accept such runs as numbers | A CIK and an accession number are written with leading zeros and hyphens, and are never numbers; quoting them makes every request harder to read. The number positions keep their codes, so no number changes meaning |
| D120 | A literal default (K13, 7, 16.7): `"default"` may be a lexical value of the argument's type, a JSON string, taken where the argument is left out in a request or a body; the canonical AST holds the literal, as it holds `asof()` | Only `"asof"`; a default in a wrapper function | `source(rank)` of C3 needs rank 1 by default, and a default that the caller cannot change must be the function's own, so it is hashed with the function |
| D121 | Facets (C2, 9.6, 16.8): an optional `facets` in a class answer, a function answer and a find result: at most five keys (`domain`, `thing`, `measure`, `region`, `frequency`), each a list of 1 to 8 names of at most 32 bytes, ascending and unique. Signed with the catalogue bundle, outside every hash | Put facets in the descriptor; a free-form tag map | Facets say how a function is catalogued, not what it computes: in the descriptor they would change every hash for a catalogue change. A closed key set keeps the catalogue's vocabulary small |
| D122 | `describe` of `<host>/catalog` is one call, kind `catalog` (C7, 16.8): the domains by number of subjects, descending, then by name, each with its label, counts, and up to five top subjects, each with its key encoding, its label and its rank-1 source as a full name | One describe per subject; the domains in a separate call | A client that reads what a mesh holds should need one request, and the answer is bounded (five subjects a domain) so it stays small. The rule text is at `/catalog/rule` |
| D123 | Withdrawal is the null version (R1, 3.6, 5.5, 8.1, 10.1, 15.11-15.13, 16.1, 16.7; `spec-0.7.0`): a stored cell's latest version may be a receipt with `withdrawn`, the reason, in place of `type` and `value`, with `inputs` empty, signed and verified as any stored receipt; a read whose latest version is a withdrawal is `not_covered` with `receipt`, `trust` and `reason`; a slice leaves a withdrawn cell out; a label is withdrawn by a withdrawal of its lookup cell, and the lookup's return type no longer allows `""` (D116 amended); a withdrawal that left a slice member out of a read counts for the receipt's `tx` and `asof`, as an input does (8.2, 15.13) | The empty string as the withdrawn value (K8, D116); a null value (3.6 forbids it); deleting the cell's history | A value cannot be null, and an absent cell cannot say why it is absent. A withdrawal keeps the history (a correction, 5.5 and D31) and says why, in a receipt that is signed. Step 7 is for computed receipts only: a withdrawal stops after step 6, at level `signed`, whatever recomputation data is supplied (10.1). The empty string was a value a lookup had to read as no object, a special case the lookup's type now refuses. A verifier re-evaluating as of the receipt's `asof` must see the same slice members, or it reports `E_INPUT_SUPERSEDED`: the withdrawal's `tx` and `asof` are the receipt's lower bounds |
| D124 | A publisher may close a bound name (R2, 9.7; `spec-0.7.0`): its binding ends at the mesh's clock at the write, with no backdating; a closed name is unbound from then (`bindings` empty, `E_NAME_UNBOUND` on a read, not listed by `describe` and `find`); closing a class closes its `N/m` names; a closed name may be bound again as a new binding | Delete the binding from the history; backdate the end | A binding is history: an answer for a past asof is immutable (5.5), so a closed name keeps its past answers and loses only the future ones. A deletion would change what a past receipt's `since` says |
| D125 | A computed receipt's `tx` with at least one input receipt (10.1 step 7.5; 8.2; `spec-0.7.0`, amending D123): `tx` is at or after the latest of its inputs' `tx`s (slice members included) and at or before its `asof`; earlier is `E_TIME_ORDER`. It is no longer required to equal the latest | Keep equality; have the verifier see the withdrawal | A withdrawal that left a slice member out raises the receipt's `tx` (D123), and it is not an input, so it is not in the manifest: a verifier cannot compute the latest `tx` and would reject a correct receipt. The lower bound still holds, so a receipt cannot claim knowledge before its inputs |
| D126 | `E_LISTED_ELSEWHERE` (S1; 5.5, 10.2; `spec-0.7.1`): a `not_covered` code, 404, beside `E_NAME_UNBOUND` and `E_NAMESPACE_SUSPENDED`, with `mesh` and `name` both required; `mesh` is exactly the origin of `name`'s host, `https://<host>` (a loopback origin for an unrooted host); never an `error` envelope's code; a verifier treats it as `E_NAME_UNBOUND` | `mesh` alone; a redirect to the other mesh; `mesh` any origin the listing mesh chooses | A client needs both to go there without reconstructing the name from its own request. The name's host is the only host that can answer for it (section 9: its key document signs its receipts), so a `mesh` naming another origin is refused rather than followed, and a listing cannot send a client to a third host. A redirect would be followed by HTTP layers that must not follow redirects (9.3) and says nothing a client can check. Additive: a client of `spec-0.7.0` refuses the new code and members with `E_ENVELOPE`, which fails safe |
| D127 | Listed results and unknown members (S2; 9.6, 16.8; `spec-0.7.1`): `listed` (true), `mesh`, `publisher` and `last_seen` (a date) together, on a function answer or a `find` result of a listed name; a client MUST ignore the members of a `find` result, a class answer or a function answer that no describe answer or find result defines; a member defined for another kind, and the members of object and catalogue answers and of the objects inside any answer, stay exact | Ignore every unknown member everywhere, object and catalogue answers and nested objects included; `listed: false` on held names; a class answer that can be listed | The contract asks for the rule in find and describe answers, which is where a listed name appears (a listing reads functions). Scoping it to members no answer defines keeps every existing vector's result: `invalid/describe-catalog-member` (an unknown `note` in a catalogue answer) and `invalid/describe-function-extra-member` (`class_hash`, another kind's member) stay invalid, so the release stays additive. Widening the rule to object and catalogue answers would turn existing invalid vectors valid, and is left for a later round. `listed` is only ever `true`, so that its presence alone says it |
| D128 | Jobs (S4; 5.5; `spec-0.7.1`): a client follows `poll` and does not resend the original request while the job is known; a mesh MAY answer a request matching a running job (cell id, pin, `asof`) with that job, and a request with a named `asof` matching a completed job with its envelope, while it keeps the job; no client check changes | A member or outcome saying that an answer was reused; reuse for a request without `asof` | The answers are those the request would have had, and the existing bindings (step 3a for `pending`, step 5 otherwise) already check them, so a reused job that does not match fails as any wrong answer does (`invalid/envelope-pending-reused-other-asof`). A request without `asof` asks for the mesh's now, which moves on, so a completed job never answers it |
| D129 | A host of plain files (S7; 9.10; `spec-0.7.1`): a files document at `/.well-known/datumesh-files.json`, beside the mesh document; index files (bindings, versions, members) and a catalogue in place of the query endpoints; one new resolution code, `E_FILES_DOC`, for the files document, the index files and the catalogue; a client that knows both documents uses the mesh document, and turns to the files document only when the mesh document is a 404 | Files members inside the mesh document; a code for each file; fixed paths without a document; a signed files document | A separate document keeps 9.6 and every client of `spec-0.7.0` as they are: they fail safe with `E_MESH_DOC`. One code is enough, since a reader's remedy is the same for each file (the host cannot be read as published) and none is a verification result. Templates rather than fixed paths let a host choose its layout (a `.json` suffix, a folder per name), under 9.6's on-this-host rule. Signing the index files would add nothing a reader can use: the receipts are signed, and a rewritten host can hide versions whether or not its index is signed (the immutability obligation) |
| D130 | Pages of versions and members files hold exactly 1,000 entries, except the last, and name the next in `next`, written in advance (9.10; `spec-0.7.1`) | Pages of any size; an index of pages; a cursor | A full page never changes again except to gain `next`, so caches keep it; a reader needs no query string to page. The page size is the contract's (F2.3, F2.4). Versions are ascending by `tx` and the publisher's clock only moves forward, so new versions always come last; members are therefore kept in publication order, not sorted by cell id, since a new cell sorting into a full page would otherwise rewrite it (found 2 Dec while implementing the writer) |
| D131 | The version as of `T` on a files host (9.10; `spec-0.7.1`): of the entries whose `tx` and `asof` are both at or before `T`, the last in the versions file's order (`tx`, then receipt hash); none before the first `tx`; a withdrawal answers `not_covered` with its receipt; with no `T`, the latest in the files | The last entry with `tx` at or before `T` whatever its `asof`; an order by `asof` | It is the version a mesh's `ok` asserts and the one a client's step 5 accepts: a receipt whose `asof` is after `T` states nothing about `T` yet. The order is 9.8's, so a mesh and a files host publishing the same receipts give the same answer (`asof-pick/*`) |
| D132 | `E_KEY_NOT_HELD` (S8; 5.6, 10.2; `spec-0.7.1`): the reference mesh's code at its convenience routes (CSV and Arrow slices, `/x/interval`), 404 `not_covered` with exactly `arg`, `value` and `held` (at most 64 distinct strings in key order, the values found); carried by no protocol envelope; the JSON protocol `/slice` keeps answering an empty slice | Answer the protocol `/slice` with it as well; leave the empty CSV; an unregistered mesh code | An empty slice is a correct protocol answer that every client handles, while a CSV holding only its header looked like data and was not. Registering the code lets clients and libraries know it, while every protocol answer stays as it is. The cap keeps the answer, and the mesh's work to give it, small |
| D133 | **Step 7.5 exact (S5) is not in `spec-0.7.1`; it moves to `spec-0.8`.** The draft: a slice manifest (15.13) gains `withdrawn`, the receipt hashes of the withdrawals that left a member out of the read (8.2), ascending and unique, each obtained and verified through step 6, each a withdrawal of a cell that matches the slice with an `asof` at or before the receipt's; and step 7.5 then requires `tx` to equal the latest `tx` of the input receipts and those withdrawals, with `E_TIME_ORDER` otherwise, restoring the equality D125 relaxed | The draft as an additive member of the manifest; a separate, uncommitted list of withdrawals served beside the manifest | Neither is additive. A manifest's structure is exact (10.1 step 7.5: `{"members", "slice"}`, `E_SCHEMA` for any other member), so every verifier of `spec-0.7.0` and earlier would refuse a manifest naming withdrawals and report a correct receipt as failing at level `recomputed`: a wrong result, not a safe failure. And a receipt's slice entry pins only the slice id and the members hash (`slice:<slice id>:<members hash>`), so withdrawals in the manifest would not be committed to by the receipt unless the entry or the members hash changed, which changes hashes. An uncommitted list beside the manifest is the mesh's statement: a mesh could leave a withdrawal out and so only make verification fail, so checking exactness against it adds no assurance. Until `spec-0.8`, D125's lower bound stands |
| D134 | 9.10, hosts of plain files, is **provisional** (`spec-0.7.2`; the owner's ruling of 5 Dec 2026): its layout is a draft until receipts are packed into pages; a writer and a reader may use it, but it will change, and no client may treat it as final | 9.10 final as released in `spec-0.7.1` | The layout keeps two files per cell, so production's cells would be about 790,000 files and 3.2 GB; a layout that packs receipts into pages replaces it, and a client that treated this one as final would break. |
| D135 | The dialect's arithmetic stated where it was only named or implied (15.9.2, 15.9.4, 15.10, 11; `spec-0.7.3`): the six day-count conventions defined as ISDA 2006 4.16 defines them (`act/act_isda` 4.16(b), `act/365f` (d), `act/360` (e), `30/360` (f), `30e/360` (g)) and `30/360_us` as Excel's `YEARFRAC` basis 0, each an exact fraction of the ordered dates rounded once; linear interpolation's steps `v0 + ((v1 - v0) * (x - x0)) / (x1 - x0)`, each rounded; `convert` exact, rounded once; unary minus subject to the range rule; and the full decimal set, 4,803,056 vectors written from this document, a release asset with its checksums in the repository and a sample of 25,556 vectors as `decimal/sample-*` | Leave the conventions to implementations; ISDA's 30E/360 (ISDA), 4.16(h), with its end-of-February and termination-date rules, for `30e/360`; the full set in git; negation exempt from the range rule | A convention that is named but not defined gives two correct implementations two answers: the engine and an independent reference written from this text chose these definitions, and agree on all 600,000 cases. Excel's basis 0 is what a spreadsheet user means by 30/360 US, and ISDA's text is what a contract means by the others. The interpolation steps and `convert`'s one rounding are what the reference always did; stating them makes the result one number. Negation is an operation and 15.9.1 covers every intermediate: the reference's negation did not check, and an independent reference found it (124 vectors). The full set is 167 MB, too large for the repository; its checksums and a sample keep it checkable, and two references keep a defect from hiding in one. All 116 `exp` hard cases (the algorithm's result beside the correctly rounded one) are in the sample, because they are where an evaluator that rounds correctly instead of following the algorithm differs |
| D136 | The unit list (`units.md` 2.3, 2.5 to 2.7; `spec-0.7.3`; the user's answers 1 and 2 of 5 Dec 2026): the 24 SI atoms with UCUM's 20 prefixes in UCUM's case-sensitive spelling (mass on `g`), the tonnes `t`, `kt`, `Mt`, `Gt`, the durations `wk`, `mo`, `a`, the fixed symbols `m2`, `km2`, `m3`, `ha`, `Wh`, `MWh`, `GWh`, `TWh`, `PWh`, and `ppm`, `ppb`: 510 new literals, every one a string of its own; tesla, siemens, henry, other prefixes on `t`, `l`, `ppt`, UCUM's alternative spellings, annotations and any unit grammar left out | A short list of the units agents tried; UCUM's full grammar parsed; tesla and siemens listed as SI lists them | The publishing trial (3 Dec) failed 244 calls on `E_CANON_UNIT`, and 43 of 60 runs published megatonnes as kilograms times 10^9. A closed list of strings keeps verification a byte comparison. The full prefix product covers every SI quantity a source publishes in; the exclusions are the strings that would silently accept a common wrong spelling (`MT`, a megatesla, for the megatonne; `mt`, a millitonne) or differ from a listed unit only in case (`S` and `s`), and `ppt`, which has two meanings. `Mt` and `Tg` both stay because sources publish both; a verifier never converts |
| D137 | The type `integer` (3.8; `spec-0.7.3`): a number's form without a fraction, no unit, never valid time, ordered numerically; in formulas a number in `1`, closed under `+`, `-`, `*`, unary `-`, `abs`, `mod`, `sum`, `min` and `max`, exact, `E_FORMULA_RANGE` from 10^34; a number becomes an integer only through `integer(x)` | A `number` in `count`; an integer with an optional unit; integers rounded to 34 digits | A counting number should not need a unit hunted for (the trial: `integer` and `int` named 80 times in `E_CANON_TYPE`), and an optional unit brings the hunt back. Treating it as `1` makes `population * per_capita` a quantity in the per-capita unit; `count` would make every such product fail. An integer that rounded would not be an integer |
| D138 | The type `year` (3.9; `spec-0.7.3`): `YYYY`, `0001` to `9999`, may be valid time with the `asof` default, no unit; `year ± integer`, `year ± n a` (whole) and `year - year` only; a bare literal from 1000 to 9999 is a year where a year is expected, and a bare number next to a year in `+` or `-` is `E_FORMULA_AMBIGUOUS` (the user's answer 2 of 5 Dec 2026): the step is `y - 1 a`, the years between `y - to_year(2000)`; ordered, so `last_before` and `first_after` work along a year (answer 3), but no metric: `nearest`, `within`, `interpolate` and bounds wait; `year_of`, `year_start`, `year_end`, `to_year`; `year(date)` unchanged | A number in `a`; a `string` year; the period class only; a bare literal in `+` and `-` as the integer step, as for dates (`d + 1` counts days) | A calendar year is the one period with a fixed, universal label, so it is a scalar; as a `string` it sorts as text and is no valid time, and as a number in `a` it would be a length of time. A bare literal is a year everywhere but `+` and `-`, so reading it there as the step gave `y - 2000` the year `0024`, the likely mistake of a writer who meant the years since 2000; two readings are refused, as D39 refuses `-a^b`, and `a` names the step without a new token. `last_before` and `first_after` need only the order; a bound or a nearest member needs a distance between years, which the period class will define |
| D139 | The type `month` (3.9; `spec-0.7.3`; the user's answer 4 of 5 Dec 2026): `YYYY-MM`, on the pattern of `year`: valid time with the `asof` default, `month ± integer`, `month ± n mo` (whole), `month - month`, `month_of`, `month_start`, `month_end`, `year_of` of a month; a bare number next to a month in `+` or `-` is `E_FORMULA_AMBIGUOUS`, as for a year; `last_before` and `first_after` along a month; no literal in a body; quarters, financial years and VAT periods wait for the period class | Waiting for the period class; a month literal `2024-03` in bodies; a bare literal as the month step | A month's label is as fixed as a year's, and monthly statistics need it now. A body token `2024-03` is not a month (`03` is not a canonical number; `2024-11` is `2024 - 11`), so a literal would change what an existing source text means; `month_of(2024-03-01)` needs no new token. A request has no variables, so a month position reads `2024-03` as a month without changing any other position. A bare number is never a month, so a year's reason does not carry over as such, but a label written in a body is bare numbers: `m - 2024-11` would silently step back 2035 months; `m + 1 mo` costs a token and keeps one rule for both periods |
| D140 | Durations (15.10; `spec-0.7.3`; the owner's note of 5 Dec 2026, item 7): a measured length is a number in `s`, `min`, `h`, `d`, `wk`, `mo` or `a`. `date + 7 d` was already the date seven calendar days later (a whole number of days, `E_FORMULA_DOMAIN` otherwise), and `date + 1 wk` is now the same; an instant moves by `wk` as by 604800 s; `convert` takes `wk` in the time group; `mo` and `a` never move a date or instant and never convert, and the error names `add_months` and the planned step function | `date + 1 mo` as `add_months`; `a` as 365.25 days on dates; `wk` only in `convert` | A week is exactly seven days in every calendar rule, so it can step a date; a Julian month or year cannot, and `date + 1 a` landing at 06:00 on the next day of the year would be wrong. Calendar steps belong to one step function (`spec-0.8`), which the error points to |
| D141 | Time on a files host (9.10, informative; `spec-0.7.3`; item 12 step 1, accepted 5 Dec 2026): the times a files host serves are the publisher's signed claims, a binding's times are unsigned, and freshness is "as published"; readers call them "stated by the publisher". A signed write log is a later step and uses the record's own segment format, not a third one | Leave 9.10 silent on time; build the write log now | 42 of 60 trial runs dated their cells five days before the run, legitimately, and a reader could not tell. Saying what a reader may conclude costs nothing and changes no file; the evidence that would prove "not after" belongs with the result roots and the packed layout |
| D142 | 8.3 corrected (`spec-0.7.3`; CONTRACT-lean-cells.md 7, ruled with the units release): the payload includes `computed_by`, so signing with another key changes the hash; Ed25519 is deterministic, so signing the same payload with the same key again gives the same bytes. Text only: no receipt, hash or vector changes. D13's "re-signing keeps the hash" holds for the same key. (The lean-cells contract calls this D135; D135 to D141 were taken by the arithmetic and units rounds, so it is D142.) | Keep the sentence "a receipt can be re-signed with a rotated key without changing its hash" | The sentence was wrong: `computed_by` names the key and is in the payload, so a receipt signed with a rotated key is a different receipt with a different hash. A reader who relied on it would expect a stable hash across rotations that no verifier gives |

## 14. Changes

### Unreleased

**A what-if reaches every list** (provisional; 5.6, 5.9, 9.6, 15.13, 16.1). A what-if gives the answer the books would give if the change were really recorded, and 5.9 says where it cannot. No receipt, descriptor, hash or envelope changes, and no vector of a release does. **Answers of released programs that change:**

- A row added, or given a value, under one list is in every list, range and `*` it belongs to; before, only in the list named. A row removed under one list is gone from all of them.
- `members` holds for every list: the rows it leaves out are gone everywhere, and its own are in all their lists.
- A removed row read alone has no value, nor has a figure that needs it; before, it still gave its recorded value.
- A value for a cell that is not recorded joins every list of its function, also as the `vary` cell of `solve`; before, none. A key written wrongly therefore adds a row, so the answer names the cells that are new: `not_recorded`, `not_recorded_total`, and the header `datumesh-not-recorded`.
- `where`, `for_each`, `follow`, `has_value`, `group`, the lookups and the list of a class's objects follow.
- Overrides that contradict themselves are refused (`E_CANON_ARG_DUPLICATE`, `E_SLICE_MEMBER`); before, they were accepted.

**The mesh document's `whatif_rule`** (provisional; 9.6): `"as_if_recorded"` says that a mesh follows this rule. **A receipt over other inputs** (provisional; 8.5): a held receipt is given for other inputs than before only while the licences allow a receipt issued now.

`lists_missed` and its header, in no release, are gone, with their ten vectors. New vectors: `checks/whatif-list-*`, `invalid/checks-whatif-list-*` and `mesh/whatif-list-*` (`tools/gen_vectors_whatif_lists.py`), and `not-recorded` among the `whatif-cells` (`tools/gen_vectors_class_layer.py`). `tools/checks.py` takes every form of override.

### spec-0.7.3

Released 2026-12-12. One release for two rounds (the user's answer 3 of 5 Dec 2026): the audit branch `spec-0.7.2-x`, drafted as spec-0.7.2 and renumbered (its decision D134 is D135 here, since the released spec-0.7.2's D134 marks 9.10 provisional), and the units, integer, year and month round of `CONTRACT-units-year-integer.md` (D136 to D141, below the arithmetic).

The dialect's arithmetic stated, with the full decimal set (D135). **Additive**: no grammar, receipt, descriptor or hash changes, and every existing vector file is byte-identical; `vectors/` gains files only (52 `decimal/sample-*`). The day counts, the interpolation steps and `convert`'s rounding are stated as the reference and the engine already computed them. The one behaviour that changes is the reference's: negating a positive number of 128 characters is now `E_FORMULA_RANGE` (15.9.1 always required it).

- **Day counts** (15.9.4, 15.7, D135). `act/360`, `act/365f`, `act/act_isda`, `30/360` and `30e/360` as ISDA 2006 4.16(e), (d), (b), (f) and (g); `30/360_us` as Excel's `YEARFRAC` basis 0, with its end-of-February rule and its order of steps. The dates are ordered first; the exact fraction is rounded once.
- **Linear interpolation** (15.9.2). `v0 + ((v1 - v0) * (x - x0)) / (x1 - x0)`, each operation rounded once, as 15.13 already wrote it.
- **`convert`** (15.9.2, 15.10). Exact, rounded once; `degC` and `K` by one rounded addition.
- **Unary minus and the range rule** (15.9.2). Stated; `tools/fdecimal.py`'s negation now applies it.
- **The full decimal set** (11). 4,803,056 vectors, a release asset with checksums in `vectors-full/decimal/SHA256SUMS`, written by `tools/gen_decimal_full.py`; a second reference, `tools/decimal_ref.py`; and a sample in the kind `decimal`, whose table (11) gains the ops and shapes it needs. The sample holds all 116 `exp` hard cases; 11 `atan2` lines whose operand had 129 characters were drawn again with canonical operands, and the sample keeps all 11.
- **Schemas.** `vector.schema.json`: the `decimal` kind's new ops, the shapes of their cases (dates, `[key, value]` pairs, an object of names), and `source` and `lines`.
- **Reference tools.** `tools/fdecimal.py` (negation; the new ops of the kind `decimal`), `tools/decimal_ref.py` and `tools/gen_decimal_full.py` (new), `tools/gen_vectors_x_sample.py` (the sample).

**Units, integers, years and months** (D136 to D141). **Additive**: no grammar of an existing form, receipt, descriptor or hash changes; every existing vector file is byte-identical, and `vectors/` gains files only (written by `tools/gen_vectors_0_7_3.py`). A client before `spec-0.7.3` refuses a descriptor or value that uses a new unit or type with `E_CANON_UNIT` or `E_CANON_TYPE` (verification steps 3 and 7.1), and so fails safe; the cost is that such a client cannot verify a receipt of a function that uses them.

- **Units** (`units.md` 2.3, 2.5 to 2.7, D136). 510 new literals, 727 in all: the SI units with UCUM's prefixes, the tonnes, `wk`, `mo` and `a`, `m2`, `km2`, `m3`, `ha`, the `Wh` family, `ppm` and `ppb`; what is left out, and why. They are also new unit suffixes in formulas (15.2 L6), where they were `E_FORMULA_UNIT` before.
- **Types** (3.8, 3.9, D137 to D139). `integer`, `year` and `month`, with `E_CANON_INTEGER`, `E_CANON_YEAR` and `E_CANON_MONTH` (10.2); in range objects (4.2, 4.4), URIs (5.2, 5.4), calls (5.8), descriptors (7: valid time and the `asof` default for `year` and `month`, literal defaults, range extents, no unit), receipts (10.1 step 4: a year or month may be a valid-time argument), formulas (15.7: `integer`, `to_year`, `year_of`, `year_start`, `year_end`, `month_of`, `month_start`, `month_end`; 15.8; 15.10; 15.13).
- **Durations** (15.10, D140). `date + 1 wk` is `date + 7 d`; an instant moves by `wk`; `convert` takes `wk`; `mo` and `a` never step a date or instant, and the error names `add_months` and the planned `step`.
- **Time on a files host** (9.10, informative, D141).
- **Bare numbers next to years and months; lookups along them** (15.8, 15.13, D138, D139; the user's answers 2 and 3 of 5 Dec 2026). `y - 2000` and `m + 1` are `E_FORMULA_AMBIGUOUS`: a year steps by an integer or a whole number in `a` (`y - 1 a`), a month by an integer or a whole number in `mo` (`m + 1 mo`), and the years between are `y - to_year(2000)`. `last_before` and `first_after` work along a year or a month key; `nearest`, `within`, `interpolate` and bounds stay `E_FORMULA_METRIC`.
- **8.3 corrected (D142).** The rotation sentence is replaced: the payload includes `computed_by`, so signing with another key changes the hash; Ed25519 signing is deterministic. Text only: no receipt, hash or vector changes.
- **Schemas.** The type enums (`defs.schema.json` and the schemas that list types) gain `integer`, `year` and `month`; the unit list in `defs.schema.json` gains the new literals.

### spec-0.7.2

Released 2026-12-05: 9.10 marked provisional (D134); nothing else changes. Every `spec-0.7.1` vector, schema and tool file is byte-identical, and `proto` is still `datumesh/1`.

### spec-0.7.1

Released 2026-12-05. The spec round of `CONTRACT-spec-0.7.1.md` (S1, S2, S4, S7 and S8; S3 is client behaviour and S6 the vectors below; S5 moves to `spec-0.8`, D133), with all of F2 of `CONTRACT-files-publishing.md` as S7. **Additive**: every existing name, receipt, descriptor and vector verifies unchanged and keeps its hash; every `spec-0.7.0` vector file is byte-identical, and `vectors/` gains files only (161). `proto` is still `datumesh/1`. A client of `spec-0.7.0` stays valid: what this revision adds, it refuses, and so fails safe.

The release-notes line, for clients: "A mesh that answers `E_LISTED_ELSEWHERE` is refused by clients on libraries before their `spec-0.7.1` releases with `E_ENVELOPE`, and find and describe answers with listed results or members a client does not know with `E_DESCRIBE`; a host of plain files, which serves no mesh document, is refused with `E_MESH_DOC`. Every existing receipt verifies unchanged, and so does every receipt a host of plain files serves."

- **`E_LISTED_ELSEWHERE`** (S1; 5.5, 5.6, 9.8, 10.2, D126). A read of a name a mesh lists from another mesh is `not_covered`, 404, with `error` `E_LISTED_ELSEWHERE`, `mesh` (the origin of the name's host, `https://<host>`) and `name`, both required and allowed with that code only; never an `error` envelope's code. A verifier treats it as `E_NAME_UNBOUND`.
- **Listed results and unknown members** (S2; 9.6, 16.8, D127). A `find` result or a function answer of a listed name carries `listed` (true), `mesh`, `publisher` and `last_seen` (a date), together. A client MUST ignore the members of a `find` result, a class answer or a function answer that no describe answer or find result defines, and a client that knows `listed` MUST present such a result as held elsewhere, naming the mesh, and read the name from that mesh. A member defined for another kind, and object and catalogue answers, stay exact, so no existing vector changes its result.
- **Jobs** (S4; 5.5, D128). A client follows `poll` and does not resend while the job is known; a mesh MAY answer a request matching a running job with that job, and a request with a named `asof` matching a completed job with its envelope, while it keeps it. No client check changes.
- **Hosts of plain files** (S7; 9.10, 10.2, 12, D129 to D131). The files document at `/.well-known/datumesh-files.json`, beside the mesh document, with its resolution and `E_FILES_DOC`; which document a client that knows both uses; the bindings, versions (paged by 1,000) and members files; the version as of an instant by the `ok` rule of 5.5; the publisher's catalogue, the form a listing reads; verification unchanged; the publisher's immutability obligation; and what such a host cannot answer. The verifiers are unchanged: they verify given receipts and resolve no names.
- **`E_KEY_NOT_HELD`** (S8; 5.6, 10.2, D132). The reference mesh's code at its convenience routes (CSV and Arrow slices, `/x/interval`): 404 `not_covered` with `arg`, `value` and `held`. No protocol envelope carries it, and the JSON protocol `/slice` keeps answering an empty slice.
- **Not in this revision: step 7.5 exact** (S5, D133). A manifest naming the withdrawals that left a member out cannot be added without refusing correct receipts at older verifiers or changing hashes; it moves to `spec-0.8`, with its draft in D133.
- **Schemas.** New: `files-document.schema.json`, `files-bindings.schema.json`, `files-versions.schema.json` (a page, with `next`), `files-members.schema.json`, `catalog.schema.json` and `key-not-held.schema.json`. Changed: `envelope.schema.json` (`E_LISTED_ELSEWHERE` with `mesh` and `name`), `describe-function.schema.json` and `find-result.schema.json` (the listed members), `describe-function.schema.json` and `describe-class.schema.json` (unknown members allowed, other kinds' members refused), `vector.schema.json` (the new kinds and outputs).
- **Reference tools.** `tools/canon.py`: the three codes, `E_LISTED_ELSEWHERE`'s envelope, the listed members and the unknown-members rule in describe and find; it runs the new kinds through `tools/files.py`, the reference checker of 9.10 and of `E_KEY_NOT_HELD`'s body. Every `spec-0.7.0` vector still passes.
- **Vectors.** 161 new, all in `vectors/`, written by `tools/gen_vectors_0_7_1.py`, in the kinds `envelope`, `describe`, `find-result`, `mesh`, `key-not-held`, `files`, `files-bindings`, `files-versions`, `files-members`, `catalog` and `asof-pick`. Every receipt in them is signed with the vector keys of `tools/gen_vectors.py` and verifies by section 10 with its host's key document alone.

### spec-0.7.0

Released 2026-11-23: the classes round of `CONTRACT-classes-round.md` (K5, K8 to K11, K13, C2, C7) and the 0.7 round of `CONTRACT-round-0.7.md` (R1 to R3, R7, R12), released as `spec-0.7.0` together with the spec-0.6.2 round below (one release for both; `spec-0.6.2` was never tagged). **Breaking**: K5, an inherited method reads the cell of the class that defines it, and binding a class binds only its own methods (16.3, D115). Every other change is additive: labels are folded in requests (16.4, 16.7, D116) and withdrawn by a withdrawal of their lookup cell (D123); `describe` of an object lists its `extensions` and, for `N[label]`, its `resolved` (16.8, D116, D117); requests chain methods, and a chain is a resolution (5.8, 16.7, D118); an unquoted digit run is a string where a string is meant (5.8, D119); a literal default (7, D120); facets on catalogue entries, in function and class answers and find results (16.8, 9.6, D121); the describe kind `catalog` (16.8, D122). The breaking change costs: a library before this round that reads an inherited method by its subclass's name gets `E_NAME_UNBOUND` or `E_FORMULA_UNRESOLVED`, and the two vectors `formula/class-inherited` and `formula/class-inherited-plain` change; no production cell changes (scripture has no subclasses). The additive changes cost a library before this round a rejection of the new members (`E_SCHEMA`, `E_DESCRIBE`, `E_ENVELOPE`), as earlier releases did for theirs.


The 0.7 round (CONTRACT-round-0.7.md R1, R2, R3, R7, R12): **withdrawal is the null version** (R1; 3.6, 5.5, 8.1, 10.1, 15.11-15.13, 16.1, 16.7; D123): a receipt may carry `withdrawn` in place of `type` and `value`, a `not_covered` envelope may carry it as `receipt` with `reason` and `trust`, and a label is withdrawn by its lookup cell's withdrawal, so the lookup's return type no longer allows `""` (D116 amended). **Closed names** (R2; 9.7; D124): a publisher closes a bound name at the mesh's clock. **Slice members** (R3; 5.9, 7.3): a whatif or a test's `inputs` may replace a slice's whole member set, `{"members": ...}`, and the scenario echoes it. **Addresses** (R7; 16.8): facet values and ranks are not in cell addresses or class names; a page path may carry a facet value. **Methods stay static** (R12; 16.3; K6, D95). **A withdrawal that left a slice member out counts for time** (D123; 8.2, 15.13): the computed receipt's `tx` and `asof` include the withdrawal's, and the withdrawal is an asof candidate, so the receipts of the `formula-eval/withdrawn-slice-*` vectors change. Step 7.5 bounds `tx` from below only (D125): a `tx` at or after the latest input's is valid, since a withdrawal the verifier cannot see may have raised it, and an earlier one is `E_TIME_ORDER`. The vectors of the round are `tools/gen_vectors_round_0_7.py` (74 new vectors, and the two K8 call vectors now expect `E_KEY_NORMALISATION`).

### spec-0.6.2

`spec-0.6.2` (CONTRACT-spec-0.6.2 P1-P4, the coordinator's D44-D47 as D111-D114): the units `shares` and `pure` and a rate per `shares`, `last_by` and `first_by`, the named `test_case` form, and the `public:` licence. **Every existing name, receipt, descriptor and vector verifies unchanged and keeps its hash**: every `spec-0.6.1` vector file is byte-identical and `vectors/` gains files only (159). `proto` is still `datumesh/1`.

The release-notes line, for clients: "A mesh that serves a function with `shares` or `pure` as a unit, a rate per `shares`, or a whole-unit argument that takes a rate's form, a formula with `last_by` or `first_by`, or a receipt or a computed receipt with a `public:` licence, is refused by clients on libraries before their `spec-0.6.2` releases with the codes they give today: `E_CANON_UNIT` for a unit, `E_FORMULA_UNKNOWN_FUNCTION` for `last_by` and `first_by` in a body, `E_CANON_LICENCE` for a `public:` licence. A named `test_case` cell is an ordinary stored cell and verifies on those libraries as any other. Every existing receipt verifies unchanged."

- **Units** (7.1, `units.md` 1 to 3, D111). `shares` (count) and `pure` (dimensionless) are literals. A rate's `per` may be `shares`: `{"of": "USD", "per": "shares"}` is money per share. A whole-unit argument reference may take a rate's resolved form `<of>/<per>`, split at its single `/` on resolution only; a listed literal that contains `/` (`m/s`) is still a literal.
- **Ordering one slice by another** (15.7, 15.11, 15.13, D112). `last_by(slice, by)` and `first_by(slice, by)`: an inner join on `by`'s open arguments (the ordering dimension), the other open arguments of `slice` as group keys, and the greatest or least `by` value per group, with ties to the later or earlier member in key order.
- **The named `test_case`** (7.3, 16.8, D113). `<host>/test_case(case, function, function_hash) -> boolean` (`function/test-case-named`). The two-argument form of `spec-0.6.1` stays valid and is counted by hash; a three-argument cell counts for a function when both its hash and its name equal the function's.
- **The `public:` licence** (8.1, 8.5, 10.3, D114). `public:<https URL>` is tier 2, "public information", between public domain (tier 1) and attribution (tier 3). Share-alike is tier 4 and restricted tier 5, the old tiers 3 and 4 renumbered. Tiers 1 to 4 are open, so a `public:` input needs no declaration; within tier 2 the byte-greatest licence is kept. Entitlement gives no new reason.
- **Schemas.** `defs.schema.json`: the unit enum gains `shares` and `pure`, a rate's `per` may be `shares`, and the licence pattern allows `public:<https URL>` up to 512 characters.
- **Reference tools.** `tools/canon.py` (units, the `public:` licence, the tiers), `tools/formula.py` (`last_by`, `first_by`). Every `spec-0.6.1` vector still passes, and each of the 159 new vectors, written by `tools/gen_vectors_0_6_2.py`, passes.
- **Vectors.** 159 new, all in `vectors/`, written by `tools/gen_vectors_0_6_2.py`: 88 valid and 71 invalid, in the kinds `unit` (13, 18), `function` (9, 10), `formula` (9, 12), `formula-eval` (11, 3), `licence` (27, 12), `entitlement` (13, 2), `receipt` (4, 11) and `envelope` (2, 3), counting valid then invalid.

### spec-0.6.1

`spec-0.6.1` (CONTRACT-build2-spec-0.6.1 S1-S3, the user's answers of 2026-11-19): DNS names as namespace segments after the host, the `test_case` convention, and `publisher` in describe. **Every existing name, receipt, descriptor and vector verifies unchanged and keeps its hash**: every `spec-0.6.0` vector file is byte-identical and `vectors/` gains files only (142). `proto` is still `datumesh/1`.

The release-notes line, for clients: "A mesh that serves a name with a DNS name in a later segment (for example `datumesh.com/relay/ecb.europa.eu/fx_reference`) is unreadable by clients on core < 0.3.10 or datumesh < 0.6.1 (@datumesh/verify < 0.6.1) and formula < 0.5.1: such a name is refused with `E_CANON_NAME` (`E_FORMULA_NAME` in a formula body), in a cell URI, a cell, a receipt, a descriptor and a describe answer. Every name valid before is valid after, and every receipt signed before verifies unchanged."

- **DNS names in later segments** (2.3, 5.1, 2.5, 4.5, 15.2 to 15.4, Appendix A, D106, D109, D110). `namespace = dns-name *( "/" segment )`, `segment = name / dns-name`. A DNS segment follows 2.1 exactly (lowercase LDH labels, no trailing dot, at most 253 characters, the last label not all digits, A-labels opaque); the 64-character limit is for `name` segments only and the whole name keeps its 512. The last segment, a class name's last segment and a method name stay a `name`: a DNS name there is `E_CANON_NAME`, as is any other segment that is neither. **A later DNS segment is a label only**: the host alone publishes the keys, decides rooted or unrooted (`example.org/x/foo.invalid/f` is rooted) and is a cell's publisher, and a verifier never fetches anything for a later segment. In a formula body, after `/` a run with `.` or `-` is a DNS segment only when `/` follows it, and the last segment is a name; `1-datumesh.com/…` without spaces stays a read under the host `1-datumesh.com` (15.4).
- **The `test_case` convention** (7.3, 16.8, D107). `<host>/test_case(function_hash, case) -> boolean`, one per host; `case` the first 16 hex digits of the SHA-256 of the JCS of `{call, asof?, inputs?, expect}`; a test cell is the host's own, with trust `primary`; a `false` cell from a host that does not own the function is an open counterexample, counted in `describe`'s `tests.counterexamples` with the mesh's own failing tests.
- **`publisher` in describe** (16.8, 9.6, D108). An optional member of a class answer and a function answer, the host of the name's namespace, checked to be exactly that host (`E_DESCRIBE`); `find` results carry `publisher` and, for a relayed function, `source` as separate members. Additive: an answer without it passes as before. Clients on libraries before their `spec-0.6.1` releases reject an answer with it (`E_DESCRIBE`).
- **Schemas.** `defs.schema.json` (`namespace`, `functionName`: DNS segments, 253 characters at most; the 64 of a name segment and the 512 of a whole name are the procedure's), `describe-class.schema.json` and `describe-function.schema.json` (`publisher`).
- **Reference tools.** `tools/canon.py`: a namespace segment after the host is a name or a DNS name (2.3), and `publisher` in class and function answers (shape, and the host of the name). `tools/formula.py`: the qualified-name lexer of 15.2 L3 (a later segment is a DNS name when a `/` follows it; the last segment is a name). All 1711 vectors pass.
- **Vectors.** 142 new, all in `vectors/`, written by `crosscheck/generate_061.py`: 28 `define` (10 valid), 24 `cell` (8), 25 `uri` (9), 17 `formula` (8), 3 `formula-eval` (3), 7 `receipt` (5), 9 `envelope` (5), 19 `describe` (9), 5 `class` (2), 4 `function` (2) and 1 `jcs`. Every row of the names table of 2.3 is a `define`, a `cell` and a `uri` vector (ids `*dns-segment-*`). `formula` and `formula-eval` are for implementations of the dialect; the other kinds are run by the verifier libraries, as before.

### spec-0.6.0

Part one of `spec-0.6.0` (CONTRACT-build2-part1-spec, Build 2): no backdating, `source` and the trust value `relayed`, digit-led words in requests, tests for public functions, scoped evaluation (`whatif`), cycles that name their path, and the describe additions. **No existing receipt or vector changes**: every existing vector file is byte-identical, `vectors/` gains files only, and no hash changes. Old receipts never get a `source` member, and their trust stays `primary`. Clients on libraries before their spec-0.6.0 releases reject a receipt with `source` (`E_SCHEMA`), the trust value `relayed` (`E_ENVELOPE`), a whatif envelope and a `cycle` (`E_ENVELOPE`), a digit-led word in a request (`E_PARSE_URI`), and the describe additions (`E_DESCRIBE`).

The release-notes line of C2, verbatim: "A mesh that serves receipts with `source` is unverifiable by clients on core < 0.3.9 or datumesh < 0.6.0 (@datumesh/verify < 0.6.0); such receipts are new, and every receipt signed before them verifies unchanged."

- **No backdating** (9.7, 9.2, 5.5, D96). A mesh MUST refuse to record a binding whose start is earlier than its own clock, and a declaration's `valid_from` or `valid_to` earlier than that clock. An absent start is the write instant; future starts are allowed. The one exception is the import of a namespace's history by a mesh that does not otherwise publish under it, which is logged. The rule is a mesh's, with its write path's own error; it has no verifier change and no code. It does not cover stored receipts' `tx` or backdated corrections.
- **`source` and the trust value `relayed`** (8.1, 8.2, 5.5, 10.1, 10.2, D97, D98). `source` is an optional member of a stored receipt, only when `inputs` is empty, with `name`, `url` and `retrieved` required and `sha256` and `takeover` optional. Its members are checked in 10.1 step 3 in member order (`E_SCHEMA`, `E_CANON_NAME`, `E_CANON_INSTANT`, `E_CANON_HEX`, `E_CANON_LICENCE`, `E_CANON_LIMIT`), and `retrieved <= issued` in step 4 (`E_TIME_ORDER`). It is hashed and signed; verification does not fetch `url`. `relayed` is the fifth trust value: the publisher's host signed a stored receipt with a `source`. `primary` now requires that there is no `source`. Step 6 of the envelope check covers both.
- **Digit-led words in requests** (5.8, Appendix A, D99). An unquoted request token may be a digit-led word, a run matching `1*DIGIT 1*( ALPHA / DIGIT / "_" )` with an ALPHA, when the whole token is no number, date, instant or period. It is a value only in a `string` position (`E_CANON_TYPE` elsewhere), where it reads as the string it spells, so `2Chr` and `1e3` are strings there and `2D` is a period as before. A run such as `2024-03-15x` is `E_PARSE_URI`. Bodies are unchanged. The request ABNF gains `request-token`.
- **Tests for public functions** (7.2, D100). Only publicly published functions require tests (the user's ruling, verbatim). A public mesh MUST refuse to publish a computed function that carries no tests, and a private or local mesh never requires them. Tests are not part of the descriptor or its hash. Their format is the mesh's, the reference mesh being `datumesh-http`.
- **Scoped evaluation: `whatif`** (5.5, 5.9, 9.6, 10.2, 15.11, D101, D102). A read with overrides (value overrides of cells, and additions and removals of members of a stored slice), optionally with `solve` (a search over one cell for a value that makes another reach a target), answered with the outcome `scenario` (HTTP 200): never signed, stored or served as a cell's value, and labelled as a scenario by every client. The client checks the scenario's cell, asof, overrides and solved against the request at step 5. Codes: `E_WHATIF_UNSUPPORTED` (a `bad_request`) and `E_WHATIF_NO_SOLUTION` (a `not_covered` fault in 15.11), both marked "whatif".
- **A cycle names its path** (5.5, 15.12, D103). An `error` envelope with `E_EVAL_UNAVAILABLE` may carry `cycle`: the path of calls, and the fixes it admits (`asof`, `lag`, `step`, `solver`, in that order). The cycle check is keyed on the cell together with the instant it is read as of, so a read through `asof(c, T)` at an earlier `T` is not a cycle.
- **describe: tests, source and the function answer** (16.8, D104, D105). A method entry and a function answer may carry `tests` (four integers, covered at most branches) and, for a relayed function, `source` (`name`, `relayed_by`, `takeover`). A function answer, `kind` `"function"`, describes a function name with `fn_hash`, `args` and `returns`, checked against the held descriptor when one is held. Schema: `describe-function.schema.json` (new).
- **Schemas.** `receipt.schema.json` (`source`), `envelope.schema.json` (`scenario`, `cycle`, the trust value `relayed`, the fault `E_WHATIF_NO_SOLUTION` in `not_covered`), `mesh.schema.json` (`whatif`), `describe-class.schema.json` (`tests` and `source` in method entries), `describe-function.schema.json` (new), `vector.schema.json` (`overrides` and `solve` in a request description, `relayed` as a trust value).
- **Reference tools.** `tools/canon.py`: the receipt `source` checks and `relayed`; the scenario outcome, request `overrides` and `solve`; `cycle`; the describe additions and the function answer; the codes in `ERROR_CODES`, in the order of 10.2. `tools/formula.py`: the request lexer's digit-led words and the date rule (bodies unchanged).
- **Vectors.** 90 new, all in `vectors/`, written by `crosscheck/generate_060.py`: 16 of kind `receipt` (2 valid), 36 `envelope` (9 valid), 11 `call` (8 valid), 22 `describe` (6 valid) and 5 `mesh` (2 valid). The verifier libraries run the kinds `receipt`, `envelope`, `describe` and `mesh`; `call` is for implementations of the dialect.

### spec-0.5.0

Part one of `spec-0.5.0` (CONTRACT-spec-0.4.4, folded into `spec-0.5.0` by the user on 2026-11-13); classes (step 1.3b) are to follow before the revision is tagged. **No `spec-0.4.3` vector's expected result changes and no hash changes**: every `spec-0.4.3` vector file and example is byte-identical, which `tests/test_migration_0_5_0.py` checks against the `spec-0.4.3` files in git. `proto` is still `datumesh/1`.

Clients on libraries before their spec-0.5.0 releases reject a loopback mesh document of an unrooted host (`E_MESH_DOC`), and a loopback `poll` or `next` (`E_ENVELOPE`); nor do they know the codes `E_UNROOTED_INPUT` and `E_NAMESPACE_SUSPENDED`. They also reject descriptors with `classes`, `default` or `key_normalisation` (`E_SCHEMA`), envelopes with `resolved` or `shadows`, with `E_SHORT_ID_AMBIGUOUS`, `E_KEY_NORMALISATION` or `E_KEY_ENCODING` (`bad_request`), or with the faults `E_FORMULA_KEY` and `E_FORMULA_DISPATCH_KEY` (`E_ENVELOPE`), and the class vector kinds.

- **Loopback URLs for unrooted hosts** (9.6, 5.3, 5.5, 5.6, 9.8, 2.5, D79; the user's decision B3 b, verbatim in 9.6). An unrooted host's mesh-document URLs, `poll` and `next` may be `http://` on `127.0.0.1`, `[::1]` or `localhost`, with an optional port, all on one origin; a loopback `poll` or `next` passes only when the request names the unrooted mesh asked. Rooted hosts stay https-only. The key document of an unrooted host is not fetched over loopback: it stays supplied out of band (the user's answer, 2026-11-13).
- **`E_UNROOTED_INPUT`** (2.5, 10.2, D80; the user's answer S1 a). Define's code for a rooted function reading an unrooted one; the new vector kind `define`. Not a verification result, not in a read envelope.
- **Suspension and `E_NAMESPACE_SUSPENDED`** (9.9, 10.2, D81). A mesh may suspend a namespace whose host's key document cannot be validated; suspension blocks writes (`put_version`, stored receipts signed by that host, `bind_name`, `define`) and never reads, verification, serving existing receipts or the key document. A cross-mesh import refused for a suspended source namespace is answered `not_covered` with the code in `error` (5.5; Q13 c, accepted), never an `error` envelope: 2 `envelope` vectors (1 valid). Write and define answer formats are a later step.
- **An unrooted host's mesh document** (9.6; S2 a) is supplied out of band, as its key document is.
- **Library findings settled** (the spec-0.4.3 releases: core RS-44 to RS-46, Python DEF-57, JavaScript 56 to 59):
  - 10.3, 11: L is collected as step 7.5 obtains the inputs, with its codes (`E_INPUT_UNAVAILABLE`, `E_INPUT_INVALID`), after R is verified through step 6 with its own; the reference no longer stops with a Python exception on a missing input or manifest. A non-empty L for a receipt without inputs is the caller's error (RS-44, DEF-57, JS 57, JS 58).
  - 8.5: the rule's arguments are checked (licences by 8.1, `fn`, `issued`, the mesh's own licence); the reference took `MIT License` as a restricted licence (JS 56).
  - 2.5: being unrooted is a property of a valid namespace, checked first (`E_CANON_NAME`); the reference answered on any string (RS-45, JS 59).
  - 11: a `licence` vector's `declarations` are given directly, `{}` for none, names not checked against `fn`'s host (RS-46).
- **Method calls, dispatch, defaults, short calls** (16.3, 16.6, 16.7, 5.8, 9.7, 15.11, 15.15, Appendix A, D86-D88). `N(keys).m(args)` resolves to the plain read of `N/m`, the same cell and cell id; extension methods by qualified name; key literals; `this` and `super` (pinned to the parent's hash); dispatch over declared classes with the hash called in lineage; the `asof` default; bare names and the `resolved` record in requests. Three formula codes (`E_FORMULA_METHOD`, `E_FORMULA_DISPATCH`, `E_FORMULA_KEY`). Schemas: `function.schema.json` (`classes`, `default`, a returned key), `vector.schema.json` (`resolved`, a world's `classes`). Reference tools: `tools/formula.py` (method calls, objects, key literals, `this`, `super`, dispatch, defaults), `canon.py` (`parse_call` with classes, bare names and `resolved`), `tools/class_world.py` (the classes of the vectors). Vectors: 22 `formula` method-call pairs and 11 invalid, 5 `formula-eval` and 1 invalid, 6 `call` and 3 invalid.
- **What a mesh says about classes** (16.7-16.9, 5.5, 9.6, 10.2, 12, D89, D90). The envelope's `resolved` and `shadows`; describe answers for classes and objects, with schemas and the client's code `E_DESCRIBE`; short ids and `E_SHORT_ID_AMBIGUOUS` (`bad_request`); the optional `describe` endpoint; what stays out of `spec-0.5.0`. Schemas `describe-class.schema.json` and `describe-object.schema.json` (new), `envelope.schema.json`, `mesh.schema.json`. Vectors: 7 `envelope` (3 valid), 8 of the new kind `describe` (2 valid), 1 `mesh`.
- **Classes, part one** (16.1, 16.2, 16.4, 16.5, 7, D82-D85; step 1.3b part A). The class descriptor, the third hashed object; define and flattening, the class hash over the flattened descriptor, inheritance, overrides, `final` and `open`, interfaces, the owner; key normalisation from a closed list; object keys as one canonical string, and the object id; `classes` and `default` in function descriptors. Ten "class" codes in 10.2 (the eight `E_CLASS_*` codes, `E_KEY_NORMALISATION` and `E_KEY_ENCODING`), none a verification result. Vectors of the new kinds `class` (38: 10 valid, 28 invalid), `normalisation` (17) and `key` (11).
- **The user's answers to classes Q1, Q6, Q10, answer 5 and answer 11** (5.5, 5.8, 7, 10.2, 11, 13, 15.11, 15.12, 16.1-16.4, 16.6, 16.7, Appendix A, D58, D91-D95; BRIEF-1.3b-partA-answers). No hash defined by `spec-0.4.3`, no receipt member and no verification step changes.
  - **Q1, requests by position type** (5.8, 16.3, D91). A request has no variables: every argument is read by its position's declared type, as a URI value is; an unquoted value is exactly one token of the dialect (number, date, instant, period, word), anything else is quoted; quotes optional and always allowed; a quoted string is only a string, so `spec-0.4.2`'s `invalid/call-type` keeps `E_CANON_TYPE`; in a class-typed position the value is a key encoding (an object, or a quoted encoding, `E_KEY_ENCODING` when malformed); a bare word in an argument position is a value, never an alias. 16.3's request example is `scripture.example.org/verse(quran, 2, 1, 255).text(uthmani)`, its body example the quoted form. `canon.parse_call` reads values by position (`_call_read`). Vectors: 3 `call`, 2 invalid.
  - **Q6 b, normalisation on the method functions** (7, 10.2, 16.2-16.4, D92). The optional `key_normalisation` on a function's `string` argument: absent means `none` (taken answer), so `"none"` is `E_SCHEMA`, and no existing function hash changes; on another declaration `E_CANON_TYPE`. Enforced on every read, plain or method: `E_KEY_NORMALISATION` in a call, `E_FORMULA_KEY` for a literal at define, and the fault `E_FORMULA_KEY` for a computed value at evaluation (taken answer: memoized like every fault). Define refuses a class whose methods' key arguments do not carry exactly its rules, with `E_CLASS_METHOD` (taken answer). Adding a rule to a published function is a new descriptor and a new hash. The sentences of 16.3 and 16.4 saying a plain read is not checked are removed. Taken answer (added): an extension method need not carry the class's rules. Vectors: 1 `function`, 2 invalid; 1 `class`, 1 invalid; 1 invalid `call` (a plain read), 1 invalid `formula`, 1 invalid `formula-eval`, 1 `envelope`.
  - **Q10 a, the class member `lookup`** (16.1, 16.2, 16.7, 5.5, D93). `lookup` names a method from a label to a key of this class: exactly one `string` argument `label`, `"order": ["label"]`, returning `{"type": "string", "classes": [<this class>]}`, exempt from the keys-first rule (taken answer, as recommended); `E_CLASS_MEMBER` otherwise; in the check order after `inverse`. A label enters a request only, as `N[label]` before a method (taken answer), read as of the call's `asof` or the mesh's now; `resolved` records `{"asof", "from", "kind": "lookup", "to"}`; a class without `lookup`, or a label without a value, is `E_NAME_UNBOUND`; the lookup method called on an object is `E_FORMULA_METHOD`. The resolution kind `label`, listed earlier in this revision and never produced, is replaced by `lookup`. Vectors: 1 `class`, 3 invalid; 1 `call`, 2 invalid; 1 `envelope`, 1 invalid; 1 invalid `formula`.
  - **Answer 5 overruled, the dispatch key fault** (15.11, 15.12, 16.6, 5.5, D58, D94). At evaluation a value outside the dispatch set, a malformed key encoding included, is the fault `E_FORMULA_DISPATCH_KEY` (taken answer: the new code), in the closed fault list; `E_FORMULA_DISPATCH` keeps its define-time meaning and, at evaluation, a method no longer bound to `<class>/m`, the mesh's failure. `invalid/formula-eval-class-dispatch-outside` now expects the fault. Vectors: 2 invalid `formula-eval` (a malformed encoding, keys not the class's), 1 `envelope`.
  - **Answer 11, one-way reads within a class** (16.3, D95). The reference tools read a method of the same class by name, through the binding of `N/m`; the class world's `fx_pair` gains `spot` (`this.rate(date)`), and `forward` reads `this.spot` and `this.rate`, both in its derived `inputs`. 16.3 says only mutual reads are excluded. Vectors: 1 `formula-eval` (`class-spot`); `formula-eval/class-forward` now has four inputs.
  - **Existing vectors of this revision changed** (none of `spec-0.4.3`): the class world's methods carry their classes' rules (`fx_pair`'s `rate`, `cross`, `forward`; `bond` and `swap`'s `price`), and `fx_pair` gains `spot` and its lookup `named`, so their function hashes, the class hashes of `fx_pair`, `fx_ndf`, `bond` and `swap`, and the vectors over them change (`formula/class-*`, `formula-eval/class-*`, `call/class-*`, `describe/*`); the class vectors' fixtures carry `upper_ascii` on their key arguments, so every `class` vector over `fx_pair` has new hashes; `fx_pair`'s missing method in two invalid vectors is now `points`. Schemas: `function.schema.json` (`key_normalisation`), `envelope.schema.json` (the faults, the `lookup` resolution), `vector.schema.json` (`lookups` in a call vector's environment). Reference tools: `canon.py`, `formula.py`, `class_world.py`.
- **Library findings (verifier libraries, spec-0.5.0)** (5.5, 7, 10.2, 11, 16.1, 16.2, 16.4, 16.5, 16.8; BRIEF-spec-0.5.0-clarifications). Three libraries (Rust core, Python, JavaScript) implemented this revision from the text; each point now says one thing, and the reference and the vectors agree with it. No hash defined by `spec-0.4.3`, no receipt member and no verification step changes, and no vector of this revision changes.
  - **JS-1, RS-a, PY-2** (5.5, 10.2): an `error` envelope may carry any code of 10.2 except exactly the listed ones: the client's `E_ENVELOPE` and `E_DESCRIBE`; the request codes `E_JOB_UNKNOWN`, `E_SLICE_AT_CELL`, `E_NAME_UNBOUND`, `E_SHORT_ID_AMBIGUOUS`, `E_KEY_NORMALISATION` and `E_KEY_ENCODING`; the define and write codes `E_UNROOTED_INPUT`, `E_NAMESPACE_SUSPENDED` and the eight `E_CLASS_*` codes. The reference already refused all but the two key codes. Vectors: 2 invalid `envelope` (a class code, `E_DESCRIBE`).
  - **RS-b, PY-1** (5.5, 5.8, 10.2): `E_KEY_NORMALISATION` and `E_KEY_ENCODING`, raised by a call, are `bad_request` codes, never `error`; `envelope.schema.json` and the reference (`REQUEST_CODES`) follow. Vectors: 2 `envelope` (valid `bad_request`), 2 invalid (in `error`).
  - **JS-2, RS-d, PY-5** (16.4, 3.5): a key value is first a string value by 3.5 under every rule, with 3.5's codes (`E_CANON_STRING`, `E_CANON_LIMIT`), so a tab, a line feed, NUL or a string that is not NFC is `E_CANON_STRING`, never `E_KEY_NORMALISATION`; `none` is any string valid by 3.5, the empty string included; every other rule rejects the empty string. `nfc_strict`'s spaces are the White_Space characters of Unicode 15.1 other than U+0020, listed (the controls among them, and U+2000 and U+2001, which are not NFC, are refused by 3.5 first). The reference's `check_key_value` applies 3.5 first; it accepted a tab or NUL under `none` before. Vectors: 1 `normalisation` (`none`, empty), 6 invalid (`none` with tab, line feed, NUL, NFD; `nfc_strict` with U+00A0; `upper_ascii` empty).
  - **JS-3, RS-g** (7, 16.1, 16.4): an unknown rule is `E_CLASS_MEMBER` in a class key and `E_SCHEMA` on a function argument; the structure is checked first, so `"none"` or an unknown rule on a non-string argument is `E_SCHEMA`, and `E_CANON_TYPE` is for a real rule there; an empty `classes`, in an argument or a return, is `E_CANON_SET`. The reference already did this. Vectors: 4 invalid `function`.
  - **JS-4, RS-f, PY-6, RS-j** (16.8, 11): the describe check is a numbered procedure: 1 parse (6.1's codes), 2 shape, 3 internal consistency (all a client holding nothing checks: ids, short id, call form, class hash, method table), 4 the held class, found by `class_hash` and never by name, 5 against it (the descriptor byte for byte; an object's key names, types and normalisations, and methods), 6 `args` and `returns` against the method functions, only when the client holds them. A `description` is 1 to 1024 bytes; `same_as` is ascending and unique. A `describe` vector may carry `functions`. The reference's `check_describe` follows the steps, checks every string member's type before using it (it raised an AttributeError on `"class": true`, RS-j) and no longer looks a held class up by name. Vectors: 4 `describe`, 12 invalid.
  - **JS-5, RS-e, PY-3** (16.5, 16.8, 11): in the object JSON a class-typed key is the typed scalar `{"type": "string", "value": <its key encoding>}`, never a nested object, and in the call form that encoding quoted; 16.5 gives the object and object id of a nested key. A `key` vector's `decoded` is the parse of the encoding; a `key` vector given `class_hash` also has `object` and `object_id` (reference: `object_of_key`). Vectors: 1 `key` (`key/nested-object`), 1 `describe` (above).
  - **PY-4, RS-f** (16.5): an encoding is one string value: at most 1024 bytes as a whole, which bounds each string inside it, and every failure to decode, a calendar-invalid date, a string value that is not NFC or holds a control included, is `E_KEY_ENCODING`; read as a call argument or a typed scalar, the string's own 3.5 checks come first. The reference's `decode_key` checks the whole encoding by 3.5 (it had no whole-length check), and a call reads a quoted encoding as a string before decoding it. Vectors: 1 `key` (at the limit), 4 invalid.
  - **JS-6** (16.1): a lookup method that takes the class keys is `E_CLASS_MEMBER`, as the text says; the reference already gives it for every wrong lookup signature (`invalid/class-lookup-signature`). Vectors: 1 invalid `class` (a lookup taking only the keys).
  - **PY-7** (16.2 step 8): define receives the interface methods' function descriptors, as it receives the class's methods' (in a vector, the `env`'s `functions`). Text only.
  - **PY-8** (16.8): the short id of a string that is not 64 lowercase hex digits is `E_CANON_HEX`; the reference's `short_id` checks it. No vector kind computes short ids alone (in a describe answer a bad id is `E_DESCRIBE`).
  - **RS-c, PY-9** (10.2, 14): 10.2 has ten codes marked "class", the eight `E_CLASS_*` codes, `E_KEY_NORMALISATION` and `E_KEY_ENCODING`, which this entry now spells out; the table's order, `E_SHORT_ID_AMBIGUOUS` before `E_DESCRIBE`, stands and the prose and `canon.ERROR_CODES` agree with it.
- **Library findings (formula, spec-0.5.0)** (5.8, 10.2, 15.6, 15.8, 15.11, 16.1, 16.3, 16.5-16.7; BRIEF-spec-0.5.0-clarifications-2, datumesh-formula `SPEC-FINDINGS.md` sections H and I). The formula library implemented this revision from the text, the reference run as a black box; each point now says one thing, and the reference and the vectors agree with it. No hash defined by `spec-0.4.3`, no receipt member and no verification step changes, and no vector of this revision changes; the new vectors are of the kinds `formula`, `formula-eval` and `call` only, which the verifier libraries skip.
  - **H1** (15.8, 15.11, 16.6): at evaluation, `<class>/m`, or the class, not bound as of the read is `E_FORMULA_UNRESOLVED` (15.8's general rule); `<class>/m` bound to another hash than the class's method is `E_FORMULA_DISPATCH`, as the text said, and not the define-time `E_FORMULA_METHOD` that 15.8 would give; both are the mesh's failures. The reference gave `E_FORMULA_METHOD` when the body could not be typed against the bindings of its own define either (a world whose `<class>/m` never had the class's hash); `formula.py` no longer checks a dispatch's method hash when typing a body for an evaluation, and leaves it to the dispatch's read. Vectors: 1 invalid `formula-eval` (`class-dispatch-rebound`).
  - **H2** (16.6): a well-formed key of a class of the set, not canonical under the class's rules, is a key of the class: the read proceeds and the method's argument rule gives the fault `E_FORMULA_KEY`; `E_FORMULA_DISPATCH_KEY` is for a class outside the set, a malformed encoding, or keys that are not the class's key names and types. The reference already did this. Text only.
  - **H3** (16.3, 16.5, 5.8): a quoted key encoding in a class-typed position is decoded against its class when known, exactly as an object literal is: a string value not canonical under its key's rule is `E_FORMULA_KEY` in a body and `E_KEY_NORMALISATION` in a call; key names or types not the class's are `E_FORMULA_TYPE` in a body and `E_CANON_TYPE` in a call (added, as for a key of a class not declared there). A bare lowercase word as an object literal's key is a variable, so such an object in a class-typed position has a non-literal key, `E_FORMULA_PLACEMENT`. The reference accepted the quoted form unchecked; `canon.check_key_of_class` now checks it, from `formula._resolve_arg` and `canon._call_read`. Vectors: 1 invalid `formula`, 1 invalid `call`.
  - **H4** (16.7): a mesh always answers with its own now; a call evaluated with no now (no `asof` and no clock, as a `call` vector without `now`) that needs one, for an `asof` default or a label's lookup, is `E_ARG_MISSING`. The reference at this revision already gave `E_ARG_MISSING` in both cases. Vectors: 2 invalid `call`.
  - **H5** (16.7, 5.5): the details of `resolved`: resolutions in the order alias, lookup, method, default; an alias recorded as written (`@name`, or a bare `name`); `aliases_tx` exactly when an alias was resolved and the snapshot is known; `resolved` absent when nothing was resolved. The reference already did this. Text only.
  - **I1** (16.7, 11): every alias is a resolution, every `@name` included, a pinned one too (`@fx@<hash>(...)`, whose `resolved.call` is the pinned full call), with or without a snapshot. A `call` vector's `resolved` is still compared only when the vector carries it (11). The reference already did this. Text only.
  - **I2** (16.7): a `method` resolution's `from` is `<class full name>(...).<method as written>`, the qualified name for an extension method, as the vectors have it. Text only.
  - **H6** (5.8): the receiver is read first, normalisation included, its keys in the order written; then the method's arguments, their values in ascending order of name. The reference already did this. Text only.
  - **H7** (5.8): in a call, the class's `lookup` method called on an object is `E_NAME_UNBOUND`, as a method the class does not have (`invalid/call-class-no-method`); the reference gave `E_PARSE_URI`. An extension method that does not take the class keys first is `E_ARG_UNKNOWN`, and its own arguments bind as any call's (`E_ARG_UNKNOWN`, `E_ARG_MISSING`), as the reference did. Vectors: 3 invalid `call`.
  - **H10** (15.6): parse(print(ast)) = ast without an environment holds for every node but a dispatch, whose class set comes from a declaration: a printed dispatch needs the function's signature (and, for a returned key, the read's descriptor) to parse back to the same AST. Text only.
  - **I3** (16.1, 16.3, 10.2): the name `P` printed in `P/m@<hash>` for `super` is the class name that `parent`'s hash is bound to in the definer's environment at define (the first in ascending order of name, should several be: added); if none is, the method's define fails with `E_CLASS_PARENT` (the reference gave `E_FORMULA_METHOD`, which stays for a class without `parent`); `parent` stays a hash. `formula.py` raises that 10.2 code from a method's define. Text and reference; no vector, since a `formula` vector's error is one of 15.11's define-time codes.
  - **I4** (16.6, 8.2): the class is relied on through its methods' bindings, bound in the same transaction as the class; a dispatching receipt's `asof` candidates are those of the `<class>/m` bindings read, and no separate class binding is read. The reference already did this. Text only.
- **Vectors** (11). 238 new, 1474 in all: 8 for the formula library's findings (above); 40 for the verifier libraries' findings (above); 28 for the user's answers (above); 2 for suspension (above); 130 for classes (above); 7 of the new kind `define` (3 valid, 4 invalid); 8 `mesh` (3 valid, 5 invalid) and 6 `envelope` (2 valid, 4 invalid) for loopback URLs; 3 invalid `licence` and 6 invalid `entitlement` for the findings.
- **Schemas.** `mesh.schema.json` (a loopback URL), `envelope.schema.json` (`poll`, `next`), `versions.schema.json` (`next`), `vector.schema.json` (the kind `define` and its `name`; loopback `bindings` and endpoints; the `licence` kind's arguments as strings, for invalid vectors).
- **Security** (12): job URLs and mesh documents of unrooted hosts on loopback addresses.
- **Reference tool.** `tools/canon.py`: `loopback_origin`, one origin per mesh document, loopback `poll` and `next` against the request's `mesh`; `is_unrooted` checks its name; `inherit_licence` checks its arguments; `input_licences` reports 7.5's codes; `check_entitlement` refuses an L for a receipt without inputs; `check_define`, the two codes, kept out of read envelopes. Cross-check: `generate_050.py`, `LIBS=0.4.3`.

### spec-0.4.3

Licence inheritance, `declarations` in the key document and unrooted namespaces, the user's decisions (CONTRACT-spec-0.4.3). **No `spec-0.4.2` vector's expected result changes and no hash changes**: every `spec-0.4.2` vector file and example is byte-identical, which `tests/test_migration_0_4_3.py` checks against the `spec-0.4.2` files in git, with the reference tool reproducing every expected result. `proto` is still `datumesh/1`, and the receipt format is unchanged.

**A mesh that serves `declarations` is unverifiable by clients on core < 0.3.7 or datumesh < 0.4.3; publishers should wait for their consumers to upgrade before declaring.** The same holds for @datumesh/verify < 0.4.3.

Envelopes carrying `E_FOREIGN_UNAVAILABLE` (or its `detail` member) are rejected (`E_ENVELOPE`) by libraries that check the closed code and member lists of `spec-0.4.2`: core < 0.3.7, datumesh < 0.4.3 and @datumesh/verify < 0.4.3.

- **Licence inheritance** (8.5, D75). A computed receipt's licence is the strictest among its inputs' (slice members included, inputs from other meshes as local ones): public domain, attribution and share-alike tiers, within tiers 1 and 2 the identifier listed last; every other licence is restricted and needs a declaration, read from the publisher's key document (the host of `cell.ns`, whatever host signs). A share-alike licence with a different share-alike licence or with any restricted licence is refused (`share_alike_conflict`), declared or not, before every restricted outcome: this revises "the strictest ancestor wins" for the share-alike case (the user's answer of 2026-11-04; D75 revised in place). A mesh that may not compute a cell answers `unlicensed` (5.5), with no new code. No inputs: the mesh's own licence, as before.
- **Declarations in the key document** (9.2, 4.5, D76). The key document may carry `declarations`: per function name under its own host, 1 to 16 dated licence entries, never removed, only closed. Anything malformed, a name under another host, an empty array or object, more than 64 names or 16 entries, rejects the document (`E_KEY_DOC`). Verification is otherwise unchanged. New limits `declarations` and `declaration_entries`.
- **The entitlement check** (10.3). Optional and separate from verification: given a receipt, its input licences and the publisher's key document, entitled or not, with one of eight named reasons; not an error code.
- **`E_FOREIGN_UNAVAILABLE`** (5.5, 9.6, 10.2, D78). A new code: outcome `error`, HTTP 502, with a required `detail` (`offline`, `network`, `dns`, `tls`, `timeout`, `refused`); a cell of another mesh that could not be reached, answered by a resolver or by a mesh fetching across meshes. A resolution and envelope code, never a verification result; told apart from `E_MESH_DOC` and `E_INPUT_UNAVAILABLE` in 5.5.
- **Unrooted namespaces** (2.5, 1, D77). Names under `.invalid`; `local.invalid` already passes 2.1. A rooted function may not read them (refused at define time); their receipts are ordinary receipts that verify where the key document is reachable.
- **Evaluation vectors** (11, `README.md`, the user's decision 4). `formula-eval` and `excel` vectors are defined against an isolated mesh; `invalid/formula-eval-depth` and `invalid/formula-eval-budget` are evaluator-only. No field is added to the vector files.
- **Other text.** The `unlicensed` row (5.5); the `error` row, `detail` and step 3 (5.5); 9.6 on the key document; the `formula-eval` receipt convention's licence predates 8.5 (11); two security notes (12).
- **Vectors** (11). 90 new, 1236 in all: the new kinds `licence` (50) and `entitlement` (11); 7 `envelope` for `E_FOREIGN_UNAVAILABLE` (2 valid, 5 invalid); 17 `keys` (2 valid, 15 invalid) for declarations, whose valid ones carry the output `declarations`; `receipt/keydoc-declarations`, `mesh/keydoc-declarations`; for unrooted namespaces `cell/unrooted-namespace`, `receipt/unrooted-key-supplied` and `invalid/receipt-unrooted-no-key-document`.
- **Schemas.** `envelope.schema.json` gains `E_FOREIGN_UNAVAILABLE` and `detail`; `defs.schema.json` gains `licence` and `declarations`; `keydoc.schema.json` gains `declarations`; `vector.schema.json` the kinds `licence` and `entitlement` and their members.
- **Reference tool.** `tools/canon.py`: `parse_key_document` and `resolve_key_document` (with declarations; `parse_key_doc` and `resolve_keys` still return the keys), `inherit_licence`, `check_entitlement`, `input_licences`, `is_unrooted`, the two kinds, `E_FOREIGN_UNAVAILABLE` and `FOREIGN_DETAILS` in `check_envelope`; `tools/gen_vectors.py` generates the new vectors. Cross-check: `generate_043.py`, `LIBS=0.4.2`.

### spec-0.4.2

The step 1.4 answers, and two additions, all the user's decisions (BRIEF-spec-0.4.2). **No `spec-0.4.1` vector's expected result changes and no hash changes**: every `spec-0.4.1` vector file and example is byte-identical, which `tests/test_migration_0_4_2.py` checks against the `spec-0.4.1` files in git, with the reference tool reproducing every expected result. `proto` is still `datumesh/1`.

Text:
- **One manifest path** (15.13): `/manifest/{slice_id}/{members_hash}`, the mesh document's `manifest` endpoint; 15.13's `/slice/<slice id>/<members hash>` is dropped, and `/slice/` is the slice endpoint.
- **The slice envelope** (5.6): an `ok` page of member envelopes, paginated by key, each bound to its cell (membership, `asof`, key order).
- **Jobs** (5.5): kept while the mesh runs; the 300 seconds hold only then.
- **Batches** (5.7): an array of `{envelope, status}` in request order, or one refusal; an `error`'s exact status travels with it.
- **Codes** (10.2): `E_SLICE_AT_CELL` (`bad_request`) and `E_NAME_UNBOUND` (`not_covered`, in its `error` member), after `E_MESH_DOC`; neither is a verification result.
- **The versions endpoint** (9.6, 9.8): optional, a template with `{cell}`; its answer lists a stored cell's versions by `tx`.
- **Immutable past answers** (5.5): an answer for a past asof may be cached forever; a backdated correction is seen at a later asof.

Additions (normative):
- **Pinning a function by hash** (2.4, 4.3, 5.1, 5.4, 5.5, 5.8, 15.2, D70). The URI's `fn_hash=` (after the arguments, before `asof`), a reference's optional `fn_hash`, the call form `name@<fn_hash>(args)`, and the envelope's `fn_hash` echo (required in answers to a pinned request but `rate_limited`, `bad_request` and `pending`, whose `request` echoes it). `fn_hash` is reserved as an argument name: a function declaring one is no longer valid (no vector and no known function has one). A pinned read in a function body is `E_FORMULA_PLACEMENT`. `E_CANON_HEX` joins the `bad_request` codes.
- **Trust `computed`** (5.5, D71): not primary, signed by the mesh asked. A request description may name the mesh asked (`mesh`); with it, `computed` is checked against the signer, and `poll` and `next` against the host.
- **Two formula built-ins** (15.7, 15.11, 15.12, 15.14, D74; the user's decision 3a): `text_of(blob)` and `remove_chars(text, chars)`, the evaluation code `E_FORMULA_BLOB_UNAVAILABLE`, their fuel, and Excel's `SUBSTITUTE` as partial. A `formula-eval` world may carry `blobs`.

Settled after the Python library's findings on `810761d` (DEF-52 to DEF-56), before the tag:
- a page's `fn_hash` equals its slice's (5.6, stated);
- a cursor is compared on the slice's open arguments, other names ignored; one lacking an open argument, or of another key type, is `E_ENVELOPE` (the reference raised a Python `TypeError` on a cursor of another type; fixed), and one that is not an object is the caller's error (5.6);
- an item's `status` in a batch is an integer member (5.5, stated);
- the order of the request checks: step 3a, after the status and before the receipt, holds `E_JOB_UNKNOWN`, the pin echo and the `pending` echo; the receipt's own `fn_hash` comparison is in step 6 (5.5, stated as the reference does).

Settled after the JavaScript library's entries 52 and 54 (and the Python library's note on DEF-53), before the tag:
- every malformed member of a request description is the caller's error, never compared as given: `cell_id`, `slice_id`, `asof`, `job`, the pin `fn_hash`, `mesh`, a cursor and its values, and members a description does not have (5.5). The reference compared most of them as given; it now raises `ValueError` before the envelope (and before a batch's body). No vector has a malformed description;
- the order of a page's checks: the page first, then each member completely, receipt included, before the next (5.6, as the reference does); one vector.

Vectors: 109 new (1146 in all): 1 in the third round; 16 in the second round (9 `formula-eval` and 1 `formula` for the built-ins, `excel/substitute`, 5 `envelope` for the findings); and of the first round 92: 13 `uri`, `ref` and `function` for pins; 27 of the new kind `call`; 1 `formula`; 38 `envelope` (pins, the two codes, `computed`, slice pages); 11 of the new kind `batch`; 2 `mesh` (`versions`). Schemas: `envelope.schema.json` (`computed`, `fn_hash`, `not_covered`'s `error`, the slice page), `cell-ref.schema.json` (`fn_hash`), `defs.schema.json` (`fn_hash` reserved), `mesh.schema.json` (`versions`), `vector.schema.json` (kinds `call` and `batch`, the request's new members), and the new `versions.schema.json`. Reference tools: `canon.py` (`parse_uri`/`format_uri` pins, `check_envelope` echo, `computed`, slice pages, `check_batch`, `parse_call`); `formula.py` (the pin token; `E_FORMULA_PLACEMENT` in a body).

### spec-0.4.1

It states six rules that `spec-0.4.0` left open, each as the reference implementation and the engine apply them, and adds two things, both the user's decisions: the `pending` envelope outcome and the mesh document. **No vector's expected result changes and no hash changes**: every `spec-0.4.0` vector file and example is byte-identical, which `tests/test_migration_0_4_1.py` checks against the `spec-0.4.0` files in git, together with the reference tool reproducing every expected result. `proto` is still `datumesh/1`.

1. **`asof(c, T)` (15.13):** the times, then the cell's arguments, then its name as of `T`.
2. **Fixed fuel (15.12):** the fixed costs of `sqrt`, `exp`, `ln`, `sin`, `cos`, `atan2` and `haversine` are charged at the call, before the arguments; powers after their operands.
3. **Members of a slice over a computed function (15.13):** evaluated in key order; the first without a value ends the read, and no later member is evaluated or charged.
4. **A rebound callee (15.8):** checked at each read, against the binding that read sees (as of the evaluation asof, or as of `T` in `asof(c, T)`); a callee not read cannot make the evaluation fail.
5. **Other evaluation codes (15.12):** every evaluation code that is neither a fault nor `E_FORMULA_NOT_COVERED` (`E_FORMULA_UNRESOLVED` at a `T` before a binding, a define-time code at a read of a rebound callee, `E_FORMULA_UNSUPPORTED`) is the mesh's failure: an `error` envelope with `E_EVAL_UNAVAILABLE`.
6. **A caught fault (8.2 rule 2):** a value resting on a fault the function caught counts, among its `asof` candidates, the latest input `asof` and binding start of the evaluation that faulted.

The reference implementation follows items 4 and 6, which it did not before (it checked every callee against the bindings as of the evaluation asof, and counted only the slice's binding start for a caught fault); no vector exercises either case. Items 1, 2, 3 and 5 are what it already did. The six items come from the 1.3 report (the formula crate's findings F1, F2 and G1-G3, and the engine 0.3.0 notes).

The two additions:

- **`pending` (5.5, D68).** A ninth outcome, HTTP 202, with `job`, `estimate_seconds`, `poll` and the echoed `request`, and no receipt or `trust`. `GET <poll>` returns `pending` again while the job runs, then the envelope the `/cell` request would have returned, checked against the original request (step 5); an unknown or expired job is `bad_request` with the new code `E_JOB_UNKNOWN`. A library's request description gains an optional `job`. No existing envelope changes: none had `pending`, and `E_JOB_UNKNOWN` was not a code (an `error` envelope may not carry it; a `bad_request` may only at a job URL).
- **The mesh document (9.6, 9.7, D69).** `/.well-known/datumesh-mesh.json`: `host`, `proto`, the bindings URL and endpoint templates; unknown members ignored. Cross-mesh resolution fetches it with the key document and rejects the host with the new code `E_MESH_DOC` when they disagree on `host` or `proto`, when either names another host, or when the mesh document is malformed. The key document (9.2) and verification are unchanged. The bindings resource answers which function a name denotes as of an instant.
- **Codes (10.2).** `E_JOB_UNKNOWN` and `E_MESH_DOC`, after `E_ENVELOPE`; neither is a verification result.
- **Vectors (11).** 46 new: 6 valid and 20 invalid envelopes for `pending`, job results and `E_JOB_UNKNOWN`; the new kind `mesh`, 3 valid and 17 invalid; envelope vectors' `request` may carry `job`. (13 more after the findings below.)
- **Schemas.** `envelope.schema.json` gains `pending` and its members, and `E_JOB_UNKNOWN` for `bad_request`; the new `mesh.schema.json`; `vector.schema.json` gains the kind `mesh`, `request.job`, `bindings` and `endpoints`.
- **Reference tool.** `tools/canon.py`: `pending` in `check_envelope`, `resolve_mesh`, the `mesh` kind; `tools/gen_vectors.py` generates the new vectors.
- **Settled after the verifier libraries' findings** (the Python library's DEF-48 to DEF-51, the JavaScript library's 46 to 50, the Rust core's RS-38 to RS-41), before the tag; no `spec-0.4.0` vector changes:
  - valid `mesh` vectors carry their outputs `bindings` and `endpoints`, and the reference tool requires them;
  - 9.6 step 4 compares the key document's `host` and `proto` only where each is a string in an object; otherwise step 5 gives `E_KEY_DOC`. (The reference had given `E_MESH_DOC` for a key document object without `proto` or with a non-string one; it now gives `E_KEY_DOC`, like a missing or non-string `host`.)
  - a 200 key-document response without a body is `E_KEY_DOC` at step 1, before the mesh document;
  - a URL is on the host when it begins `https://<host>/`; every brace of an endpoint template belongs to one of its placeholders (the reference had accepted a lone `}`; it now rejects it); `bindings` is not a template; unknown endpoints are not checked;
  - `poll`'s host is a DNS name (an empty host, a port or userinfo is `E_ENVELOPE`); comparing it with the host asked is the client's check.
  - 13 more vectors: 10 `mesh` (2 valid), 3 envelopes (1 valid), 1037 vectors in all.

### spec-0.4.0

The formula dialect and slice-as-lineage (step 1.3). **No hash of any receipt whose inputs are single cells changes, nor of any descriptor without `order` or `extent`**: receipts gain no member, `inputs` gains an entry form used only by receipts that read slices, descriptors gain two optional members, and `formula` is a new language. Every `spec-0.3.0` vector file and example is byte-identical, and every expected result is unchanged. `tests/test_migration_0_4_0.py` checks this against the `spec-0.3.0` files in git, recomputes every receipt hash with the `spec-0.3.0` and the new tool, and runs both tools side by side on fuzzed receipts with single-cell inputs and fuzzed descriptors without `order` or `extent`. `proto` is still `datumesh/1`.

- **The formula dialect (section 15).** `code.lang = "formula"`: grammar (15.2-15.4, Appendix A), resolution and the canonical AST (15.5), the printed body (15.6), built-ins (15.7), types (15.8), decimal arithmetic and the transcendental algorithms (15.9), units, angles and haversine (15.10), codes (15.11), evaluation, faults and fuel (15.12), slices (15.13), the Excel table (15.14) and the forms reserved for classes (15.15).
- **Slice-as-lineage (4.4, 8.1, 8.4, 10.1 steps 3 and 7.5, 15.13).** A slice read is one `inputs` entry `slice:<slice id>:<members hash>`; the manifest lists its members. New code `E_SLICE_MEMBER`.
- **Descriptors (7).** Optional `signature.order` (positional arguments bind by it) and argument `extent` (the cells of a slice over a computed function). Absent, a descriptor is unchanged; verifiers of `spec-0.3.0` reject a descriptor with either.
- **The three items from step 1.2b.**
  - 8.2's SHOULD for computed issuers now includes the start of every name binding relied on, explicit transaction times read, and the evaluation asof of asof-dependent functions (D33 revised).
  - `E_INPUT_SUPERSEDED` (10.1 step 7.6, 10.2, D62): a recomputation that read a later version of an input, or other members of a slice, is success at level `signed` with the code: the receipt is historical, not wrong.
  - The wording gaps: a descriptor given as text (7.1, the Python library's DEF-40 and the JavaScript library's note 36); no code when step 7 is not attempted (7.6, DEF-41); an `env` status written without fraction or exponent (11, JavaScript 37); `recompute.inputs` entries are always strings (11, RS-29); the `error` member's wording (5.5, RS-30).
- **Envelopes (5.5).** `not_covered` gains the optional member `fault`, a formula evaluation fault; no existing envelope's result changes. A mesh MUST NOT serve an asof-dependent receipt as `ok` for another asof.
- **Units (`units.md`).** `min`, `h`, `d`, `km` and `deg` added.
- **Limits (4.5).** `extent` (4096) and `members` (1048576).
- **Reference tools.** `tools/formula.py` (lexer, PEG parser, resolver, checker, printer, evaluator with lineage and fuel) and `tools/fdecimal.py` (integer decimal arithmetic and the 40-digit algorithms), standard library only; `tools/canon.py` gains slice entries, manifests, `order`, `extent`, `E_SLICE_MEMBER`, `E_INPUT_SUPERSEDED`, the envelope `fault` and the new vector kinds; `tools/gen_formula.py` generates the new vectors.
- **Schemas.** `slice.schema.json` and `manifest.schema.json`; receipt `inputs` entries, descriptor `order` and `extent`, the envelope `fault`, and the new vector kinds and members.
- **Settled after the verifier libraries' findings** (the Python library's DEF-42 to DEF-47, the JavaScript library's 38 to 45, the Rust core's RS-31 to RS-37), each as the reference tool already behaved; no vector's result and no hash changed:
  - 10.1 step 7.6, a superseded input, stated exactly: the replaced entry absent from the lineage, a replacement of the same cell id with a strictly later `tx` (not compared with the receipt's), signature-valid and hashing to its entry, a slice decided by its slice id alone, the lineage a set, its other items not validated, and an item that is not a string replacing nothing (the reference tool raised on one; it now ignores it);
  - 4.4: which shape a slice object, version slice and range object is; the check order inside them (a range's `type` first; `E_SLICE` last for a cell-shaped slice; a version slice's cell, then its markers, then `from` and `to`); a version slice with `from` after `to` is empty;
  - 10.1 step 7.5: the manifest's check order; membership in a range is in the type's order; an open argument admits any value; a duplicate cell is found at its second member, before its `asof`;
  - 7: an `order` entry that is not an argument is `E_CANON_SET` whatever its form; an empty extent and an empty `order` are allowed; the check order of extent values and range ends; the formula rules of 15.6 are not a verifier's (10.1 step 7.1);
  - 11: how a `slice` vector's input is classified; the prose governs where a schema keyword would give another code (the schemas' `uniqueItems`, `maxItems` and name patterns on `order`, `extent` and manifest members are removed); the `skipped` line of a runner in a cross-check;
  - the schemas' control characters are `\u` escapes again (the JavaScript library's entries 31 and 45), with a test.
- **Settled after the independent formula implementation's findings** (`datumesh-formula`, its SPEC-FINDINGS.md), each as the vectors and the reference already behaved; no vector's result changed: the computed-receipt conventions of `formula-eval` and `excel` vectors and an `excel` vector's descriptor (11); the fuel table made exact (`window`, free nodes, when a slice is charged; 15.12); how nesting and nodes are counted, lexing edge cases, tokens that cannot start an operand, lambda placement and key-set arguments (15.3); the error order of resolution (15.5); the built-ins' real parameter labels and the printed order of optional ones (15.7); `degC` and bare literals as applied (15.10); which operations round (`mod` does; `abs`, negation, `floor`, `ceiling` do not; 15.9.2); the 40-digit steps (15.9.3); step interpolation, the stored version answering, bindings as of `T` in `asof(c, T)` (15.13); `find` past the end; the descriptor check order (15.6). Four reference defects fixed, with tests: `if()` with four arguments, a non-integer where an integer is required, `fixed()` past 1024 bytes, and operator chains up to the node limit.
- **Vectors.** 613 new, 978 in all: 293 `formula` (172 valid, 121 invalid), 155 `formula-eval` (121, 34), 78 `excel`, 20 `decimal` (300 or more cases each), 18 `slice` (11, 7), 30 slice-lineage `receipt` (13, 17), 16 `function` with `order` and `extent` (4, 12), 3 `envelope` with `fault` (1, 2).

### spec-0.3.0

Time rules that work with real lineage. Two rules turned out unworkable with real data, and both become more permissive. It changes no hash: every receipt hash, cell id, function hash, canonical form and signature in the `spec-0.2.1` vectors is unchanged, and every `spec-0.2.1` vector file is byte-identical except the one whose expected result changed, which differs only in its result members and description. `tests/test_migration_0_3_0.py` checks this against the `spec-0.2.1` files in git, and recomputes the receipt hash of every receipt in every `spec-0.2.1` vector, inputs and envelope receipts included. `proto` is still `datumesh/1`.

- **D17 revised (8.2, 10.1 step 7.5, 10.2).** An input receipt's `asof` is at or before the receipt's `asof` (`E_TIME_ORDER`), instead of equal to it. Stored inputs are signed by their publishers at their own `asof` and cannot be re-signed, so a computed cell with two stored inputs published at different times could never satisfy the old rule. `tx` is still the latest input `tx`. By signing, `computed_by` asserts each input was its cell's latest version as of the receipt's `asof`; recomputation checks determinism given exactly those inputs, not their currency.
- **D31 revised (5.5).** For `ok`, the receipt's `asof` is at or before the requested `asof`, as for `stale`, instead of equal to it. An equal `asof` forced a newly signed receipt for every distinct `asof` requested, so no receipt was reusable. `ok` asserts the receipt is the cell's latest version known as of the requested `asof`; `stale` differs only in that the mesh cannot assert that, and carries `age_seconds`. On the wire the two are told apart by `outcome` and by `age_seconds`; neither assertion is checkable by a client.
- **Two SHOULDs (8.2, D33).** A stored receipt's publisher sets `asof = tx`; a computed receipt's issuer sets `asof` to the latest input `asof`. No vector's result depends on them.
- **`E_EVAL_UNAVAILABLE` (10.1 step 7.6, 10.2, 11, D34).** A verifier that cannot evaluate the function reports this code with success at level `signed`; the receipt stays signature-valid. Step 7.7 still runs, and its failure replaces the code. In the vectors, a `recompute` without `value` means evaluation is unavailable, and a valid receipt vector gains the output `code`. A valid receipt vector's expected result is success at `level`, with `code` when given. A mesh may carry the code in an `error` envelope.
- **Library questions settled.**
  - A non-integer HTTP status, or none, is a failed retrieval (`E_KEY_UNAVAILABLE`; 9.3, 11).
  - A descriptor is obtained as a JSON value; `null`, or a JSON string in a vector, is a descriptor offered and fails the hash check (`E_FN_HASH_MISMATCH`); only obtaining nothing is `E_FN_UNAVAILABLE` (10.1 step 7.1, 11, D35).
  - The 128-character media type limit is on the whole media type, with no per-name limit (3.7).
- **Reference tool.** `tools/canon.py` follows all of the above, reports `code` for receipt vectors, and no longer crashes on an `https` response without `status`.
- **Vectors.** 26 new, 365 in all.
  - Time rules: `receipt/computed-inputs-earlier-asof`, `receipt/computed-input-equal-asof`, `invalid/receipt-input-later-asof`; envelopes `envelope/ok-earlier-asof`, `envelope/ok-equal-asof`, `envelope/ok-no-requested-asof`, `envelope/served-ok` and `envelope/served-stale` (one receipt and request, both outcomes), `invalid/envelope-ok-later-asof`, `invalid/envelope-stale-later-than-request`, `invalid/envelope-stale-earlier-asof-without-age`, `invalid/envelope-ok-with-age`.
  - `E_EVAL_UNAVAILABLE`: `receipt/eval-unavailable-stored`, `receipt/eval-unavailable-computed`, `receipt/eval-unavailable-blob-checked`, `invalid/receipt-eval-unavailable-fn-unavailable`, `invalid/receipt-eval-unavailable-input-unavailable`, `invalid/receipt-eval-unavailable-input-later-asof`, `invalid/receipt-eval-unavailable-blob-mismatch`, `envelope/error-eval-unavailable`.
  - Settled questions: `invalid/keys-status-string`, `invalid/keys-status-missing`, `invalid/receipt-descriptor-null`, `invalid/receipt-descriptor-text`, `scalar/blob-media-type-long-subtype`, `invalid/scalar-blob-media-type-long-subtype`.

**Expected results that changed.** One, because the rules became more permissive:

| Vector | spec-0.2.1 | spec-0.3.0 | Why |
|---|---|---|---|
| `invalid/envelope-wrong-asof` | `E_ENVELOPE` | valid: `ok`, trust `primary`, receipt hash `19a5fe3a744c5792f747fb4c286ce396ab44b95922de4f07937502fe595b6f81` | Its receipt's `asof` is a day before the requested `asof`, which `ok` now accepts (D31). The file keeps its path under `invalid/`. |

No other vector's expected result changed. In particular, `receipt/computed-with-lineage` and the other computed vectors have inputs with an equal `asof`, which the revised D17 still accepts, and `invalid/envelope-stale-later-asof` stays `E_ENVELOPE`.

### spec-0.2.1

A text-only revision. It changes no hash: every `spec-0.2.0` vector file is byte-identical, which `tests/test_migration_0_2_1.py` checks. It writes down rules that the reference tool and both verifier libraries already followed, settles the gaps the libraries reported, and adds 20 vectors. Two outdated vector descriptions were corrected; nothing else in an existing vector changed.

- **Ed25519 strictness (10.1 step 6)** is now defined rule by rule, not by reference to libsodium. Six new vectors carry hand-built signatures that a permissive verifier accepts:
  - S not reduced;
  - a small-order key;
  - a small-order R;
  - a non-canonical R;
  - an R with x = 0 and the sign bit set;
  - a mixed-order key, which must be accepted.
- **Check orders:**
  - step 4's consistency checks run in the order listed;
  - URI parameter names (5.4 step 3);
  - container checks, and the length limit after the lexical form (4.5);
  - JSON parse errors (6.1);
  - step 7.1 checks the hash before canonical form;
  - step 7.2 checks unknown, then missing, then type.
- **JSON type codes (3):** a `value` that is not a string or boolean is `E_SCHEMA`; the wrong one of the two is `E_CANON_TYPE`.
- **New limit (6.1):** nesting deeper than 64 levels is `E_PARSE_JSON`, checked before anything else in the text. The two libraries previously broke at different depths, above 512.
- **`parse` (5.1, 5.4):**
  - an unreadable signature, meaning not an object, or a declaration that is not an object or has no type, is `E_SCHEMA`;
  - the outer URI grammar (path split, values containing `=`) is stated;
  - `asof` decoding is stated.
- **Grammar and member rules:**
  - the licence grammar (8.1);
  - key reference codes (9.1);
  - the key document's exact members, and that an invalid curve point is not a document error (9.2);
  - a 200 response without a document is `E_KEY_DOC` (9.3).
- **Smaller statements:**
  - instants report every failure as `E_CANON_INSTANT` (3.3);
  - NFC uses Unicode 15.1 data or later (3.5);
  - the `stored` convention is not enforced (7);
  - vector-format notes (11).
- **Reference tool fixes:** `tools/canon.py` no longer crashes on a 200 response without a body, or on deep nesting.

### spec-0.2.0

Three additions, released together so that there is one migration.

- **Units (7.1, `units.md`).** Number arguments and number returns declare a unit: a listed literal, a reference to a string argument, or a rate `{"of", "per"}`. `returns` stays a bare type name for every other type (D23). New code `E_CANON_UNIT`.
- **Blobs (3.7).** A sixth type, `blob`: `<sha256>:<length>:<media type>`. Verification step 7.7 checks content when it is available. New codes `E_CANON_BLOB` and `E_BLOB_MISMATCH`.
- **Response envelope (5.5).** The JSON body a mesh returns: outcome (including `bad_request` for malformed requests), trust label, staleness, supersession, quotes, rate limits and errors, with HTTP status mappings. It is unsigned and outside the receipt. A client binds its receipt to the request: the same cell id, and when an `asof` was asked for, the same `asof` (`ok`) or one at or before it (`stale`) (D31). New code `E_ENVELOPE`, schema `schemas/envelope.schema.json`.
- **Open points from `spec-0.1.1` resolved.**
  - Userinfo and ports in a cell URI are `E_PARSE_URI` (5.1).
  - The outer grammar is checked before any name (5.4 step 1).
  - Step 7.5 now checks an input receipt's hash after verifying it, as the vector `invalid/receipt-input-invalid` always required.
  - The reference tool follows all three, and new vectors cover userinfo, ports and the check order.
- **Vectors.** New kinds `unit` and `envelope`, the receipt field `blob_hex` with the output `blob_checked`, and the envelope field `request`. 136 new vectors.

JCS, hashing, signing, keys and verification steps 1-6 are unchanged. The receipt format is unchanged: `proto` is still `datumesh/1`, and no member was added.

**What changed.** A descriptor with a number member now has a unit, so its bytes and function hash changed. Everything that embeds such a function hash changed with it: cell ids, receipt bytes, receipt hashes and signatures. A `spec-0.1.1` descriptor with a number member fails `E_CANON_UNIT` under this revision; no publisher had one. Changed hashes in the vectors (old, then new):

| Vector | Hash | spec-0.1.1 | spec-0.2.0 |
|---|---|---|---|
| `cell/fx-rate` | cell id | `9ebea149cfe52c62a8cd23287c2c25f8a704bc0c2fa59ab0c5c9dcd55313c6b3` | `f566f2838815a8649fe467b7a41876c5d2b4deca9afb974b8c50caafd4633ca5` |
| `cell/idn-a-label` | cell id | `618ae3e71a97a3ba5ccfe0d8aacc65545398f6d2086d15435df6eca912a31fd6` | `22ed67f6963758206ee4eef5f9765ecb0b2eb79164ff3eee537193fb781832ef` |
| `cell/max-arguments` | cell id | `d7b340cd7559a69839accef9bf8c0ce8e99e0f2606e4821ecdc6cb5fa2ee8f11` | `b0b646900957fc0d410446543ed76838bbb0eb8666a2a0d5aa54b94f17996533` |
| `cell/namespace-path` | cell id | `9b86987b0cddde785e0c563e0b35422de8049467c0780ae00e683efc1ee26e97` | `bd5c8fa308731672e7b946c825ebea3de33d762053c2466551478bb88ea5b7bf` |
| `cell/no-arguments` | cell id | `dcc38effea66f3e4f87d07280f7ded1bde1051f9dd416b013234d9a90f66a567` | `55f39026b5d68516244758d43a1ff8bee208dd23615ec9b5a1fe43c0c800493d` |
| `cell/slice` | cell id | `f22dfb6463b44a3d109178081f71c926a9e7e1d6b92613f395a9585d24d3fac8` | `6046e961e3573d42422565754037c2b4d1c4bfe744f3a3a323d69b62c71c10f8` |
| `function/computed-convert` | function hash | `794a960b7fa32ae7763a2308766864b52fa27920f48fb328b5c3413300eaf876` | `014fc97eb3a442ab28a96d89131ccfd11c9eec8187595578c212b392d0702c71` |
| `function/no-arguments` | function hash | `4184dc316637adb1837b3224ef0043f8766786321e2048b7f0a653a684483159` | `6548c6e298e8f66b98295303aaac8fcf45bed6fff3bdedcbda2ce8d49d6dedbb` |
| `function/stored-fx-rate` | function hash | `88445cddbf86a358e1318934bfc8160728a9a0ff2b05b50be6c0fee2eb3e5af4` | `7b58ecb8fd23b644c87951d0bd609790ff547cbb23fed27186c669ce2ce0aa80` |
| `receipt/computed-two-inputs` | receipt hash | `0dc78d69228376bcf5d33400af6830e60c1ab14d3b032c90e4ac5e3f5b19ac7e` | `8c2ae5c04d287b9571d2c05a8f51c5bb79a59d19c2dfcbd552f6e0528d6fb5b8` |
| `receipt/computed-with-lineage` | receipt hash | `46cce62c62419ba5486cc592d47affa453901e003e61327bedeec8dfd69bc859` | `9f4d8814808d783e83b0424f90439fbbedc5f73457828d0ed346b0f424a85527` |
| `receipt/date-value` | receipt hash | `9d195c19f362edcd1950e61711823df881ece975230da905b60825283d3ae3d4` | `d2566102ab6fec1b2acc11cb524e1d3de71f8ded3135837d00f503418c51b00f` |
| `receipt/historical-asof` | receipt hash | `b5540615da5ae5a1ffecb166526ebe4f6814199991658a3e78ef50bf16c9e44a` | `b3364bca98cb936f81f12d84b9134216abb3270538390f662c3b7d35ad2f23d1` |
| `receipt/rotated-key` | receipt hash | `d2d01a26527bb85b9c6587037ba26b56751e30fb5edab48f74771f3190dba013` | `e7347ac3732d56286d45aa99af3f6d7346a6bb18540fbe2396bf6c865e3ddd74` |
| `receipt/stored-number-second` | receipt hash | `8dd337dbddb7194551dc094b89f81e1c82ffd853273a4a4ce19cc86ee08bedd1` | `9b34fa55582d96c85949bc64673dd89aa9c19b5c104362bbb3cd37e61ec699ac` |
| `receipt/stored-number` | receipt hash | `501f744d910c585859a5be4f3b62385ed0d6803db53dbbf95dff5097a68bee0d` | `19a5fe3a744c5792f747fb4c286ce396ab44b95922de4f07937502fe595b6f81` |
| `receipt/string-value` | receipt hash | `5fa7375ae6db221588824f66fda176e28dbfaf5fa1230401c8d51b88e639be56` | `50cd62b0b12aab79f6ab14648f661bfa03231d61f50d1f0a178092306a55cd85` |

Every invalid vector built from these descriptors, cells and receipts changed its bytes, with the same expected error. URI vectors changed only their `signature` input, which gained units; their outputs are unchanged. Each changed vector says so in its description.

**What did not change.**

- Descriptors with no number member: `is_holiday` (`ed1f0ecb7166dd6d70ae263456e3af94147d4781f43035e534b9368e9561f84a`) and `last_trade` (`c9e0d9f0d0cb8b5be729b6e30a4e89fbfa2ff2e6b55f18632751b2f0f7acb923`).
- Their receipts: `receipt/boolean-namespace-path` (`0c3feb4c797f580d279287dbe11a41eed45cfd00c72c3e983dbd5e7ab69cacbf`) and `receipt/instant-no-valid-time` (`935b74a360c9b37f35094192834b86dc1b2bf74f33b43f30bd84c581545dd57e`), byte for byte, signatures included.
- All 26 scalar, 5 JCS, 10 URI and 1 reference hashes, every key id and every key document.

### spec-0.1.1

- **Removed DNS TXT key publication.** Section 9.3 used to define `_datumesh.<host>` TXT records with a precedence rule. The HTTPS document is now the only key source; any retrieval failure, including 404, is `E_KEY_UNAVAILABLE` (9.3). `E_KEY_UNKNOWN` now means only that the document lacks the key id. The vectors for DNS were removed and the `env` format lost its `dns` member.
- **Added 9.4:** retrieving keys is separate from verifying.
- **Open question for the engine:** the limit of 4096 `inputs` per receipt (4.5) stands for now. A computed cell over a long slice may need more inputs than that, or an intermediate aggregation cell; the engine step decides.

The receipt format, canonical encoding and all hashes are unchanged: every receipt valid under `spec-0.1` that names a key published over HTTPS is valid under `spec-0.1.1`, with the same hash.

## 15. The formula dialect

`code.lang = "formula"` is the default language for computed functions: an Excel-compatible expression language over cells. It is not a general language. Its executable form is `tools/formula.py` (with `tools/fdecimal.py` for numbers); the vectors of kinds `formula`, `formula-eval`, `excel` and `decimal` are normative examples (section 11).

### 15.1 Purity and scope

A body is one expression. Its only values are the function's arguments, literals and cell reads. There is no I/O, no clock, no randomness, no mutable state, no loop, no accumulator and no cursor; iteration is only over slices, through aggregates, lookups and scans. `asof()` is the evaluation asof (15.12), a constant within an evaluation. A function may read itself with other arguments (recursion is only through cell reads, never inside a body); a cell that reappears on the evaluation stack is a cycle. A function returns a scalar; slices are values inside a body only.

**Inputs are derived, never declared.** A formula descriptor's `inputs` is exactly the set of fully qualified function names its body reads (15.5). A callee is always a lexical name, never a value, so the set is determined statically; a body that would need a dynamically constructed name fails at parse (`E_FORMULA_DYNAMIC_NAME`, `E_FORMULA_FORBIDDEN`).

### 15.2 Lexical rules

Tokens are recognised by **longest match**, trying these classes in order at each position. Whitespace between tokens is SP, HTAB or LF; CR and any other character outside a token are `E_FORMULA_SYNTAX`. Whitespace is never allowed inside a token. The whole body is lexed before it is parsed.

| # | Token | Form | Notes |
|---|---|---|---|
| L1 | instant | `date "T" 2DIGIT ":" 2DIGIT ":" 2DIGIT "." 6DIGIT "Z"` | Only the canonical form (3.3). Anything shaped `YYYY-MM-DDT…` that is not a canonical, real instant is `E_FORMULA_INSTANT`. |
| L2 | date | `4DIGIT "-" 2DIGIT "-" 2DIGIT` | Always a date, never a subtraction. Not a real day, or followed by a word character: `E_FORMULA_DATE`. |
| L3 | qualified name | `dns-name *( "/" segment ) "/" name` | A DNS name (2.1), so it contains a dot and its last label is not all digits; the last segment is the function (2.3). Since `spec-0.6.1` a segment after the host may be a DNS name: **after a `/`, a run of letters, digits, `_`, `.` and `-` that contains `.` or `-` is a DNS segment only when a `/` follows it**, and must then be a name or a DNS name (2.3); **the last segment is a name** (the run's longest prefix of `a-z`, `0-9`, `_`, as the lexer of `spec-0.6.0` read it), and what follows it is the next token. A run that looks like a qualified name but breaks 2.1-2.3 is `E_FORMULA_NAME`. |
| L4 | alias | `"@" name *( "/" name )` | A short name, replaced at define time by the resolver's alias map. |
| L4a | pin | `"@" 64LHEX`, directly after a qualified name or alias, not followed by a word character | Since `spec-0.4.2`: the function hash a request pins (5.8). Anything else after such an `@` is `E_FORMULA_NAME`. In a body, a pinned read is `E_FORMULA_PLACEMENT`. |
| L5 | number | `( "0" / %x31-39 *DIGIT ) [ "." 1*DIGIT ]`, canonical (3.1) | Non-negative; a leading `-` is the unary operator. A non-canonical run (`1.50`, `01`, `1.`, `.5`, `1e5`, over 128 characters) is `E_FORMULA_NUMBER`. `1..2` is `1`, `..`, `2`. |
| L6 | unit suffix | after a number, optional SP or HTAB, the **longest unit literal of `units.md`** (index units included) not followed by a word character | `10 m/s` is ten metres per second; `10 m / s` divides ten metres by `s`. A following word that is a keyword is not a suffix. Any other word is `E_FORMULA_UNIT`, except digits directly followed by `D`, `M` or `Y` (`1M`, `10Y`), which are reserved for period keys (`E_FORMULA_RESERVED`, 15.15). The unit `1` is never a suffix. Since `spec-0.7.3` the list is longer (`units.md` 2.3, 2.5, 2.6), so `5 Mt`, `1Mt`, `2 wk` and `3 a` are numbers with units; before, a number followed by such a word was `E_FORMULA_UNIT`, so no valid body changes meaning, and no new literal is a keyword. |
| L7 | string | `DQUOTE *( string-char / 2DQUOTE ) DQUOTE` | A doubled quote is a quote; there are no other escapes. The content follows 3.5 (assigned, NFC, no controls) and the 1024-byte limit: `E_FORMULA_STRING`. |
| L8 | word | `ALPHA *( ALPHA / DIGIT / "_" )` | Classified in 15.2.1. |
| L9 | punctuation | `..` `->` `<>` `<=` `>=` `(` `)` `[` `]` `,` `:` `*` `+` `-` `/` `^` `&` `=` `<` `>` `.` | `==` and `!=` are `E_FORMULA_SYNTAX` (write `=`, `<>`). A lone `.` is reserved for methods (15.15). |

#### 15.2.1 Words

Keywords and built-in names are **case-insensitive** and printed in lowercase; everything else is case-sensitive.

1. Keywords: `if then else let in and or not true false`.
2. Reserved: `this`, `super` (classes, 1.3b): `E_FORMULA_RESERVED` anywhere.
3. Forbidden function names, when followed by `(`: `now today rand randbetween randarray indirect offset info cell clock time random sleep fetch http eval`: `E_FORMULA_FORBIDDEN`, reporting the token as written. Without `(` such a word is an ordinary name.
4. A word followed by `(` is a built-in (15.7), `ellipsoidal_distance` (reserved: `E_FORMULA_UNSUPPORTED`), or `E_FORMULA_UNKNOWN_FUNCTION`. User functions are always written qualified or as an `@alias`.
5. A word not followed by `(` is a variable: an argument, a `let` name or a lambda parameter. It must be a name (2.2; `E_FORMULA_NAME`); a word with a capital letter is reserved for key literals (`E_FORMULA_RESERVED`, 15.15).

A formula function cannot have an argument named after a keyword or reserved word (`E_FORMULA_RESERVED`); `asof` cannot be an argument name at all (2.4). A label (`name:`) may be any name, so other functions' arguments called `in` or `if` can still be passed.

### 15.3 Grammar

The grammar is a PEG: alternatives are tried in order and the first that matches wins. It is given in ABNF notation in Appendix A; this section restates its structure.

- A body is an expression. `expr = or-expr / if-expr / let-expr`.
- `if c then a else b` and `let x = v in b` extend as far right as possible; `else` is mandatory. They appear only where a whole expression is expected: the body, a parenthesised expression, an argument, a branch, a `let` value or body, a lambda body. As an operand they need parentheses (`E_FORMULA_PLACEMENT`).
- Excel's `if(c, a, b)`, `and(a, b, …)` and `or(a, b, …)` are accepted as calls and resolve to the keyword forms. A body that starts `if (` is the function form exactly when the first parenthesised expression is followed by `,`.
- A read is a qualified name or alias, optionally pinned (`@<fn_hash>`, a request form, 5.8), followed by `(` and arguments; each argument is an expression, `*` (an open argument, when followed by `,` or `)`), or a range `[lo..hi]` with expression ends. A qualified name not followed by `(` is `E_FORMULA_SYNTAX`: there are no function values.
- A built-in call takes expressions; the second argument of `map` and `filter` is a lambda, `x -> e` or `(x, k1, …) -> e`. A lambda anywhere else, and `*` or a range outside a read, are `E_FORMULA_PLACEMENT`.
- Positional arguments come before labelled ones (`E_FORMULA_ARG_ORDER`); a label appears once (`E_FORMULA_ARG_DUPLICATE`).
- `(e)(x)`, `"a.org/f"(x)` and `f(x)(y)` are `E_FORMULA_DYNAMIC_NAME`; `).` and `x.y` are reserved for methods (`E_FORMULA_RESERVED`).
- **Limits** (`E_FORMULA_LIMIT`): a body over 1 MiB; nesting deeper than 256; more than 65,536 nodes. Nesting counts one level for every expression parsed (the body, each argument, each branch, a `let` value and body, a lambda body, each range end), one more for every parenthesis, and one for every `not`; a run of unary minus signs adds nothing. So 127 nested parentheses are accepted and 128 are not. Nodes are the canonical AST's objects (15.5), `open` and `range` markers included. An operator chain is not nesting: `a + a + … + a` is accepted up to the node limit.

Readings fixed by the vectors and the reference (an independent implementation found each):
- **Lexing.** A number's run covers digits and points up to a `..`, and a following exponent (`0.1.` and `1e5` are `E_FORMULA_NUMBER`; `1..2` is `1 .. 2`). An instant is exactly the 27 characters of 3.3 (`…Z.` is an instant, then a reserved `.`). A qualified name has non-empty labels (`a.b...org/f` is not one), and `x.org/` followed by something that is not a name is `E_FORMULA_NAME`. Since `spec-0.6.1` the same holds for each later segment: a run followed by `/` that is neither a name nor a DNS name (`ECB.europa.eu`, `ecb.europa.eu.`, `ecb_x.europa.eu`, `ecb..eu`, `-ecb.europa.eu`, `10.0.0.1`, `bank-x`) is `E_FORMULA_NAME`, and a dotted run as the last segment before `(` is not a segment at all: the name ends where the name characters end, and `datumesh.com/relay/ecb.europa.eu(d: d)` is `datumesh.com/relay/ecb` followed by `.europa.eu(…)`, a qualified name that is not called (`E_FORMULA_SYNTAX`). Period keys are digits only (`1.5M` is `E_FORMULA_UNIT`).
- **A token that cannot start an operand** reports what it is: `^` `E_FORMULA_AMBIGUOUS`; a comparison operator `E_FORMULA_CHAIN`; a lone `.` `E_FORMULA_RESERVED`; `->`, `*` and `[` `E_FORMULA_PLACEMENT`; `not(` as an operand `E_FORMULA_PLACEMENT`; `not x` as an operand, `true(`, `false(` and other keywords followed by `(` `E_FORMULA_SYNTAX`. `let` not followed by a name reports what an operand there would (`let = 1` is `E_FORMULA_CHAIN`).
- **Lambdas** are recognised in every built-in call argument (a name, or parenthesised names, before `->`), never in a read argument (where `->` is `E_FORMULA_PLACEMENT`). Their placement, the second argument of `map` or `filter` (positional, or labelled `fn:`), is checked at resolution, after the whole body has parsed. `if(` followed by a label is the keyword form.
- **Key-set arguments** (`E_FORMULA_UNSUPPORTED`): a read argument that is a `within(…)` call.

### 15.4 Precedence and ambiguity

From tightest to loosest:

| Level | Construct | Associativity |
|---|---|---|
| 1 | literals, reads, calls, `( )` (a unit suffix is part of its number) | — |
| 2 | `.` method (reserved, 15.15) | — |
| 3 | `^` | none: `a^b^c` is `E_FORMULA_AMBIGUOUS` |
| 4 | unary `-` | prefix; `-a^b` is `E_FORMULA_AMBIGUOUS`; no unary `+` |
| 5 | `*` `/` | left |
| 6 | `+` `-` | left |
| 7 | `&` | left |
| 8 | `=` `<>` `<` `<=` `>` `>=` | none: `a < b < c` is `E_FORMULA_CHAIN` |
| 9 | `not` | prefix |
| 10 | `and` | left |
| 11 | `or` | left |
| 12 | `if`, `let`, `->` | extend to the right |

The tree is binary at every level; with rounding (15.9), `+` and `*` are not associative, so its shape is part of the meaning. A unary minus is allowed in an exponent (`2^-1`).

Where two readings are plausible, the rule settles it or the input is rejected:

- **Division against `ns/fn`.** A qualified name begins with a DNS name, which contains a dot; a variable never does. `x/f(y)` with `x` an argument is a division. Short names need `@`.
- **Hyphenated hosts.** `a-b.org/f(x)` is the call of `a-b.org/f` (longest match); `a - b.org/f(x)`, with spaces, subtracts. The same longest match applies to a host that starts with digits and a hyphen: `1-datumesh.com/relay/bank-x.example/rate(d: d)` is a read under the host `1-datumesh.com` (it is unbound unless defined: `E_FORMULA_UNRESOLVED`), and `1 - datumesh.com/relay/bank-x.example/rate(d: d)` subtracts (`formula/dns-segment-digit-hyphen-host`, `formula/dns-segment-minus-left`).
- **Dotted segments** (since `spec-0.6.1`). In a qualified name a later segment may be a DNS name (2.3), and a `-` or `.` inside a name is part of it only when a `/` follows the run: `datumesh.com/relay/ecb.europa.eu/rate(d: d)-1` is the read of `datumesh.com/relay/ecb.europa.eu/rate` minus 1, `…/rate(d: d)/datumesh.com/relay/treasury.gov/yield(d: d)` divides one read by another (the `/` after the parenthesis is the operator, the `/` inside a name is not), and `.status()` after a call is still a method call (`datumesh.com/register/dataset(source: "ecb.europa.eu", code: "reference_rates").status()`). The last segment is always a name: a `.` or `-` after it ends the name.
- **Units.** `10 m/s` against `10 m / s` (15.2 L6); `5 x` is `E_FORMULA_UNIT`, not a product.
- **Ranges.** `[1..2]`, `[1.5..2]`; `[1...2]` is `E_FORMULA_NUMBER`.
- **Powers.** Excel reads `-2^2` as 4 and `2^3^2` as 64, mathematics as -4 and 512: both rejected. Write `(-2)^2`, `-(2^2)`, `(2^3)^2` or `2^(3^2)`.
- **Dates.** `2024-10-15` is a date; `2024 - 10 - 15` subtracts.
- **Comparisons** do not chain; write `and`.

The printer (15.6) puts spaces round every binary operator, so no printed body contains a whitespace-sensitive form.

### 15.5 Resolution and the canonical AST

Resolution turns the parse tree into the **canonical AST**, a JSON value. It runs after parsing and before checking. `E_FORMULA_UNKNOWN_FUNCTION`, `E_FORMULA_FORBIDDEN`, `E_FORMULA_ARG_ORDER` and a duplicate label are parse errors, reported in text order after the whole body is lexed. Resolution then walks the tree in source order. For a read: the callee first (`E_FORMULA_ALIAS`, `E_FORMULA_UNRESOLVED`, `E_FORMULA_POSITIONAL`, too many positional arguments), then each argument in source order (its label's name, then its value), then duplicates, unknown labels and missing arguments. For a built-in: arguments bind one at a time (too many positional, an unknown label, a duplicate, then the value), then missing required ones; `and`, `or` and `asof` check their arity first. In checking (15.8), a `let` name and lambda parameters are checked before their value and body, and the left operand of `and` or `or` before the right one. The steps are:

- aliases become fully qualified names (`E_FORMULA_ALIAS`); a qualified name must have a binding at define time (`E_FORMULA_UNRESOLVED`), the function being defined included;
- keywords and built-in names become lowercase; `if(c, a, b)` becomes an `if` node and `and(a, b, c)` becomes `(a and b) and c`;
- **positional read arguments bind by the callee's `signature.order`** (7) and become labelled. A positional argument in a read of a function whose signature has no `order` is `E_FORMULA_POSITIONAL`; more positional arguments than `order` lists is `E_FORMULA_ARITY`; then labels are checked against the callee's arguments (`E_FORMULA_ARG_DUPLICATE`, `E_FORMULA_ARG_UNKNOWN`, then `E_FORMULA_ARG_MISSING` in JCS order of names);
- built-in arguments bind to their parameters (15.7): required parameters positional, optional ones labelled;
- nothing else changes: no constant folding, no reordering.

Nodes are objects discriminated by `node`: `num` (`value`, the canonical lexical form, and optionally `unit`), `str`, `bool`, `date`, `instant`, `var` (`name`), `op` (`op`: a binary operator, `neg` or `not`; `args`), `if` (`cond`, `then`, `else`), `let` (`name`, `value`, `body`), `read` (`fn`; `args`: an object from argument name to an expression, `{"node": "open"}` or `{"node": "range", "hi", "lo"}`), `call` (`fn`, `args`, `named`), `lambda` (`params`, `body`, and provisionally `keys`: an object from each renamed parameter to its open argument, absent when none is renamed; `(x, day: day)` is written `(x, day)`), `agg` (`name`: the aggregate of `scan`, `window` and, provisional, `group`), `key` (`name`: the dimension named by `along`), `dispatch` (16.6) and, provisional, `object` (16.3). The AST contains no JSON numbers.

The **canonical AST hash** is SHA-256 of the AST's JCS bytes. It is in no protocol object; grammar vectors pin it.

### 15.6 The printer and `code.body`

A formula descriptor's `code.body` is the **printed canonical AST** followed by one LF: single spaces round every binary operator and `->`, keywords spaced, `name: value` labels in reads (ascending), built-ins with required arguments positional and optional ones labelled, a unit suffix after one space, strings with doubled quotes, and the fewest parentheses the precedence table allows plus those the rejected forms require. A formula descriptor whose body is not the print of its AST is not canonical (`E_FORMULA_NOT_CANONICAL`); one whose `inputs` differs from the derived set is `E_FORMULA_INPUTS`; one whose signature has no `order` is `E_FORMULA_ORDER`. They are checked in this order: the descriptor's canonical form (7), `E_FORMULA_ORDER`, the body's own codes (compiled against the descriptor's signature), `E_FORMULA_NOT_CANONICAL`, then `E_FORMULA_INPUTS`. So each formula has one body and one function hash.

For every canonical AST but a dispatch (and, provisional, an object as a value), parse(print(ast)) = ast, without an environment: a printed body has only full names and labelled reads. A dispatch node (16.6, since `spec-0.5.0`) is the exception: its `classes` come from a declaration, of the argument it is called on or of the key a read returns, so a printed dispatch (`instrument.price(date: date)`) parses back to the same AST only with the function's signature (and, for a returned key, the descriptor of the read), the environment it was resolved in. (Provisional: a printed `object` node (16.3) is the second exception: without an environment that has the class it parses back as a read of the class's name.) Every other node round-trips without an environment.

### 15.7 Built-ins

The names in the table are the parameters' labels: every parameter, required or optional, may be given by label (`abs(x: a)`), positional ones first. Arguments in brackets are optional; the printer writes required ones positionally and optional ones labelled, in the order of this table (not ascending: `interpolate(…, method: "linear", bound: 1 h)` prints `method` before `bound`). An aggregate, `concat`, `and` and `or` take one slice or one or more positional scalars of one type, and no labels; `asof` takes none or two positional arguments.

| Built-in | Result |
|---|---|
| `sum(slice)` | Exact sum, rounded once; 0 on an empty slice. Not of `degC`. |
| `count(slice)` | Member count, unit `count`. |
| `mean(slice)` | Exact sum divided by the count, rounded once. |
| `min(slice)`, `max(slice)` | Least or greatest value (numbers, dates, instants, strings). |
| `first(slice)`, `last(slice)` | The first or last member in key order (15.13). |
| `last_by(slice, by)`, `first_by(slice, by)` | Since `spec-0.6.2`: per group, the member of `slice` whose `by` value is the greatest (`last_by`) or the least (`first_by`); a tie goes to the later or earlier member in key order. The join and the groups are as in 15.13. |
| `group(slice, by, aggregate)` | Provisional (the class layer): the aggregate of the members of `slice` that have one value of `by`, keyed by that value under the name `by`, and by the group keys (15.13). |
| `follow(link, target)` | Provisional (the class layer): for each member of `link`, the value of `target` at the thing it names (15.13). |
| `has_value(link, target)` | Provisional (the class layer): for each member of `link`, whether `target` has a member at the thing it names (15.13). |
| `where(read, value)` | Provisional (the rows by value): the members of `read`, a read of a stored function with an open argument, whose value is `value` (15.13). |
| `for_each(read, list, ...)` | Provisional (the class layer): the slice `read`, a read with an open argument, at the keys of the lists (15.13). |
| `median(slice)` | The middle value; for an even count, the two middle values' exact sum halved, rounded once. |
| `stdev(slice)`, `stdev_p(slice)` | Sample and population standard deviation (15.9.2); of `degC`, in `K`. |
| `at(slice, key, [along])` | The member at `key`. |
| `latest(slice, [bound], [along])` | The last member along the dimension; with a bound, none if older than `asof() - bound` (asof-dependent). |
| `last_before(slice, x, [bound], [along])` | The member with the greatest key at or before `x`. |
| `first_after(slice, x, [bound], [along])` | The member with the least key at or after `x`. |
| `nearest(slice, x, [bound], [along])` | The member nearest to `x`; on a tie, the earlier key. |
| `within(slice, x, bound, [along])` | The slice of members within `bound` of `x`. |
| `interpolate(slice, x, [method], [bound], [along])` | `"linear"` (default) or `"step"`; no extrapolation; `"spline"` is `E_FORMULA_UNSUPPORTED`. |
| `map(slice, fn)` | `fn` is a lambda `x -> e`: same keys, values `e`. Further lambda parameters name open arguments and bind to their key values. A parameter may give the key another name, `key: name` (provisional, the class layer; `lambda-key` in Appendix A): `(x, day: d) -> d`. |
| `filter(slice, fn)` | `fn` is a lambda `x -> p`: the members for which `p` is true. |
| `scan(slice, aggregate, [along])` | The running aggregate along the dimension, per group. |
| `window(slice, n, aggregate, [along])` | The aggregate of the trailing `n` members; members with fewer than `n - 1` predecessors omitted. |
| `otherwise(x, fallback)` | `x`, or `fallback` when `x` is `E_FORMULA_EMPTY` or `E_FORMULA_ABSENT`. |
| `stop(text)` | Provisional (15.12): no value, and nothing above it has one. `text`, a string literal that is not empty, says why. Its type and unit are those the place asks for. It stands only where a formula's result can stand: as the whole body, a branch of `if`, the body of a `let`, or the fallback of `otherwise`. |
| `asof()` | The evaluation asof (asof-dependent). |
| `asof(cell, T)` | The value of the cell's version answering as of `T` (a transaction-time read). |
| `versions(cell, from, to)` | The slice of the cell's versions with `tx` in `[from, to]`, keyed by `tx`. |
| `abs(x)`, `floor(x)`, `ceiling(x)` | Exact. |
| `round(x, [digits])`, `round_up(x, [digits])`, `round_down(x, [digits])` | Excel's ROUND (half away from zero), ROUNDUP, ROUNDDOWN. |
| `mod(x, divisor)` | Excel's MOD: the sign of the divisor. |
| `sqrt(x)` | SQRT-T40 (15.9.3). |
| `exp(x)`, `ln(x)` | EXP-T48, LN-ATANH80; dimensionless. |
| `sin(x)`, `cos(x)` | TRIG-T24; `x` in radians (dimensionless) or `deg`. |
| `atan2(y, x)` | ATAN2-T32, in radians. Excel's ATAN2 takes `(x, y)`. |
| `pi()` | The 40-digit pi rounded to 34. |
| `haversine(lat1, lon1, lat2, lon2)` | HAVERSINE (15.10): metres, to the millimetre. |
| `convert(x, unit)` | Between units of one group by an exact factor (15.10). |
| `if(condition, then, else)`, `and(a, b, …)`, `or(a, b, …)` | Excel's forms of the keywords. |
| `date(year, month, day)` | A date; not a real day: `E_FORMULA_DOMAIN`. |
| `year(date)`, `month(date)`, `day(date)`, `weekday(date)` | `weekday` is ISO: Monday 1. |
| `end_of_month(date)` | The month's last day. |
| `integer(x)` | Since `spec-0.7.3`: `x`, a number in `1` (or bare, or an integer), as an integer; not a whole number: `E_FORMULA_DOMAIN`; 10^34 or more in magnitude: `E_FORMULA_RANGE` (15.8). |
| `to_year(n)` | Since `spec-0.7.3`: the year numbered `n`, an integer or a whole number in `1`; outside 1 to 9999: `E_FORMULA_RANGE`; not whole: `E_FORMULA_DOMAIN`. A bare literal from 1000 to 9999 is already a year where a year is expected (15.8). |
| `year_of(x)` | Since `spec-0.7.3`: the year of a date or of a month, a `year`. (`year(date)` keeps returning a number, as Excel's `YEAR` does.) |
| `year_start(y)`, `year_end(y)` | Since `spec-0.7.3`: the first and the last day of a year, dates. |
| `month_of(date)` | Since `spec-0.7.3`: the month of a date, a `month`. (`month(date)` keeps returning a number.) |
| `month_start(m)`, `month_end(m)` | Since `spec-0.7.3`: the first and the last day of a month, dates (`month_end(month_of(d))` is `end_of_month(d)`). |
| `add_days(date, n, [calendar], [weekend])` | Calendar days; with a calendar or weekend, business days (Excel's WORKDAY). |
| `add_months(date, n, [calendar], [roll], [weekend])` | Excel's EDATE; with a calendar or roll, rolled to a business day (`"following"`, `"modified_following"`, `"preceding"`). |
| `business_days(from, to, [calendar], [weekend])` | Excel's NETWORKDAYS: both ends inclusive, negative when reversed. |
| `year_fraction(from, to, convention)` | `"act/360"`, `"act/365f"`, `"act/act_isda"`, `"30/360"`, `"30e/360"`, `"30/360_us"`, each defined in 15.9.4 (since `spec-0.7.3`); the order of the dates does not matter. |
| `is_holiday(date, calendar)` | Whether the date is a member of the calendar slice. |
| `date_of(instant)`, `instant(date)` | The UTC date; midnight UTC. |
| `len(text)` | Code points. |
| `upper(text)`, `lower(text)` | Unicode 15.1 full case mappings, locale-free. |
| `trim(text)` | Excel's TRIM: U+0020 trimmed at both ends and collapsed inside. |
| `concat(a, b, …)` | Joined; the same as `&`. |
| `substr(text, start, length)` | Excel's MID: 1-based, in code points. |
| `find(needle, text, [start])` | 1-based position, case-sensitive; 0 when not found, and when `start` is past the end of the text; `start < 1` is `E_FORMULA_DOMAIN`. |
| `text(x)` | The canonical lexical form of any scalar. |
| `fixed(x, digits)` | Excel's FIXED without separators. |
| `text_of(blob)` | Since `spec-0.4.2`. The content of a blob whose media type is `text/plain`, decoded as UTF-8, as a string (NFC, at most 1024 bytes: `E_FORMULA_RANGE`). Another media type, content that is not UTF-8, or content that breaks 3.5 after NFC (a control character, a trailing line feed included, or an unassigned code point) is `E_FORMULA_DOMAIN`. Only `text/plain` is text: a blob's media type carries no charset, and other text types (`text/csv`, `text/markdown`) are formats whose structure a string would lose. |
| `remove_chars(text, chars)` | Since `spec-0.4.2`. `text` without every code point that occurs in `chars`, then NFC. It works on code points of the NFC text, so a precomposed character (`ü`) is one code point and is not split; Hebrew points and accents are separate code points in NFC and are removed one by one. |

A calendar is a slice with one open date argument; a date is a holiday when it is a member. `weekend` is `"sat-sun"` (default), `"fri-sat"`, `"sun"` or `"none"`. Enumeration arguments (`method`, `convention`, `roll`, `weekend`, the unit of `convert`, the aggregate of `scan` and `window`) are literals from their lists (`E_FORMULA_ENUM`). **Blob content** (since `spec-0.4.2`). `text_of` needs a blob's content, which no value contains: the evaluator obtains it from its resolver (a mesh's store, a verifier's offered content) by the blob's SHA-256, and accepts it only when its length and hash are the blob's. Content it cannot obtain is `E_FORMULA_BLOB_UNAVAILABLE`, the evaluator's failure, not a fault of the cell (15.12): a mesh answers `error` with `E_EVAL_UNAVAILABLE`, and a verifier recomputing the receipt (10.1 step 7.6) without the content reports `E_EVAL_UNAVAILABLE` at level `signed`. The blob is in the lineage already, as the value of an input receipt or an argument; its content is fixed by its hash, so the content adds no `inputs` entry, and recomputation needs it besides the inputs. A mesh that says `computed` (5.5) serves it at its `blob` endpoint (9.6). The media type is checked before the content is obtained.

Every string result, `fixed`'s and `text`'s included, is normalised to NFC with Unicode 15.1 data (a computed value, not an input) and is at most 1024 bytes (`E_FORMULA_RANGE`). Where an integer is required (`digits`, `start`, `length`, `n`, the arguments of `date`, a number of days), a value that is not one is `E_FORMULA_DOMAIN`; a value of the type `integer` (since `spec-0.7.3`) is accepted there, as a number in `1`.

### 15.8 Types and checking

The types are the nine scalars (six before `spec-0.7.3`) and **slices** `slice<T, keys>`: members, each a key tuple over the open arguments and a value of type `T`. A slice is never an argument, a branch of `if`, or a function's result (`E_FORMULA_SLICE_VALUE`). There are no implicit conversions (`E_FORMULA_TYPE`): `"a" & 1` is an error, `"a" & text(1)` is not. Blobs can be compared with `=` and `<>`, passed and returned.

**Integers, years and months** (since `spec-0.7.3`, D137 to D139).

- **An integer is a number in `1`** wherever a number is expected: `population * per_capita_t` is in `t`, and an integer is accepted where a number in `1` (or a bare number) is. The reverse needs `integer(x)`: a number is never accepted where an integer is required (`E_FORMULA_TYPE`), except a bare literal that is a whole number, which is an integer there. `+`, `-` and `*` of two integers, unary `-`, `abs` and `mod` of integers, and `sum`, `min`, `max`, `first`, `last` and the lookups over integers give integers; a whole bare literal with an integer gives an integer. Every other operation (`/`, `^`, `sqrt`, `mean`, `median`, `round`, an operand that is a number) gives a number in `1`. The result of an operation or built-in that gives an integer is exact, never rounded: 10^34 or more in magnitude is `E_FORMULA_RANGE`, and `integer(x)` of a number that is not whole is `E_FORMULA_DOMAIN`. An integer has no unit to mismatch: with a number in another unit it is a number in `1` (`n + x` with `x` in `kg` is `E_FORMULA_UNIT_MISMATCH`).
- **A year** takes only these operations: `year + integer`, `integer + year` and `year - integer` give a year, and so do `year + n a`, `n a + year` and `year - n a` with a number in `a`, the step in years, which must be whole (`E_FORMULA_DOMAIN` at evaluation: `y + 0.5 a`); a result outside `0001` to `9999` is `E_FORMULA_RANGE`. `year - year` gives an integer, the number of years between them; comparisons, `min`, `max`, `first`, `last` and the lookups; `text`. Any other operation on a year is `E_FORMULA_TYPE` (`year * 2`, `-year`, `year + year`, `year + 12 mo`, `year + x` with `x` a number in `1`). **A bare number next to a year or a month in `+` or `-` is `E_FORMULA_AMBIGUOUS`** (since `spec-0.7.3`, D138, as D39 refuses `-a^b`): `y - 2000` could mean the year 2000 years before `y` or the years since 2000, so the writer says which: `y - 1 a` (or `y - n` with `n` an integer) for a step, so that `y - 2000 a` is the year `0024` when `y` is 2024, and write `y - to_year(2000)` for the 24 years between. The rule is on the operand, not the token: `1 + y`, `y + 1.5` and `let k = 1 in y + k` are refused too. Everywhere else a bare literal next to a year is a year: in a comparison, `min`, `max`, a branch of `if`, `otherwise`, an argument, a lookup's key or the return, it must be a whole number from 1000 to 9999 (`E_FORMULA_TYPE` otherwise; below 1000 write `to_year(n)`).
- **A month** takes the same operations as a year: `month ± integer` and `month ± n mo` (a whole number in `mo`) give a month (`2024-12` plus `1 mo` is `2025-01`; outside `0001-01` to `9999-12` is `E_FORMULA_RANGE`), and so does `n mo + month`; `month - month` gives an integer, the number of months between them; comparisons, `min`, `max`, `first`, `last`, the lookups and `text`. `month + 1 a` is `E_FORMULA_TYPE`. A month has no literal in a body: a bare literal is never a month (`E_FORMULA_TYPE`), and a fixed month is written `month_of(2024-03-01)`. A bare number next to a month in `+` or `-` is `E_FORMULA_AMBIGUOUS`, as next to a year: write `m + 1 mo` (or `m + n` with `n` an integer). A bare number is never a month, so `m + 1` has one reading; it is refused because a month written as a label is two bare numbers in a body: `m - 2024-11` is `(m - 2024) - 11`, a month 2035 months before `m`, where the writer meant the months since November 2024 (`m - month_of(2024-11-01)`).
- **Read arguments and returns.** An argument declared `integer` receives an integer or a whole bare literal; `year`, a year (a bare literal from 1000 to 9999 included); `month`, a month. `signature.returns` of `integer` takes an integer body (a whole bare literal included), and `number` in `1` takes an integer body; a `year` or `month` return takes a body of that type.
- **Key literals.** An integer or year in a read's argument or a range end is written as a number (`f(y: 2024)`, `f(y: [2000..2024])`), a month as `month_of(...)`.

**At define time** the checker walks the canonical AST depth first, left to right (a read's arguments in ascending label order), and reports the first failure: names in scope (`E_FORMULA_UNKNOWN_NAME`, `E_FORMULA_SHADOW`), built-in arity, argument types and units against the callee's signature, every node's type and unit (15.10), lambdas (`E_FORMULA_LAMBDA_PARAM`, and `E_FORMULA_LAMBDA_READ`: no cell reads inside a lambda; join instead), extents (15.13), joins (`E_FORMULA_JOIN`), lookups (`E_FORMULA_METRIC`, `E_FORMULA_ALONG`), transaction-time reads (`E_FORMULA_TX_ARG`), and finally the return type and unit against `signature.returns` (`E_FORMULA_RETURN_TYPE`, `E_FORMULA_RETURN_UNIT`).

**At evaluation** the remaining failures are faults (15.12), absences and the evaluator's own limits. **A callee name rebound since define time** (since `spec-0.4.1`, stated) is checked at each read, against the binding that read sees: as of the evaluation asof, or as of `T` in `asof(c, T)`. The body must check, with the define-time rules and codes, with that binding in place of the one it was checked with; if it does not, the read fails with the define-time code. The one exception is a dispatch's read of `<class>/m` bound to another hash than the class's method, `E_FORMULA_DISPATCH` (16.6, since `spec-0.5.0`). A callee that the evaluation does not read (in a branch not taken, say) cannot make it fail.

### 15.9 Numbers

#### 15.9.1 The rule

Every operation computes its exact result, rounds it once to **34 significant digits, half-even**, then applies the **range rule**: the result in canonical form (3.1) has at most 128 characters, or the operation fails with `E_FORMULA_RANGE`. The rule applies to every intermediate, not only to the returned value. There is no exponent form, no infinity, no NaN and no negative zero (a zero result is `0`). No float appears anywhere.

The reference library for tests is Python's `decimal` in `Context(prec=34, rounding=ROUND_HALF_EVEN, Emin=-6143, Emax=6144, clamp=0)` with `InvalidOperation`, `DivisionByZero` and `Overflow` trapped, plus the range rule. Because every operand satisfies the range rule, no operation reaches those exponent limits.

#### 15.9.2 Operations

| Operation | Definition |
|---|---|
| `+` `-` `*` | Exact, rounded once. |
| `/` | The exact quotient rounded once; a zero divisor is `E_FORMULA_DIV_ZERO`. |
| comparison | Exact. |
| `x ^ n`, `n` an integer | `abs(n) <= 1024` (`E_FORMULA_DOMAIN`). The exact power rounded once; for `n < 0`, 1 divided by the exact power, rounded once; `x^0` is 1; `0` to a negative power is `E_FORMULA_DIV_ZERO`. |
| `x ^ y`, `y` not an integer | POW-EXPLN (15.9.3). |
| `sum`, `mean`, `median` | As in 15.7: exact sums, one rounding. |
| `stdev`, `stdev_p` | `m` = mean; `ss` = the exact sum of the exact squares `(x_i - m)^2`, rounded once; `v = ss / (n - 1)` (or `/ n`), rounded once; the result SQRT-T40 of `v`. `stdev` needs two members, `stdev_p` one (`E_FORMULA_EMPTY`). |
| `abs`, unary `-`, `floor`, `ceiling` | Exact: not rounded (a 39-digit argument keeps its 39 digits). Unary `-` is subject to the range rule like any intermediate (since `spec-0.7.3`, stated): the negation of a positive number of 128 characters has 129 and is `E_FORMULA_RANGE`. `abs`, `floor` and `ceiling` never make a canonical form longer than 128 characters. |
| `round`, `round_up`, `round_down` | Exact, then the range rule. A huge positive `digits` leaves the value as it is; a huge negative one gives 0. |
| `mod` | The exact remainder `a - b * floor(a / b)`, rounded once to 34 digits like every arithmetic result. |
| `year_fraction` | The exact fraction of its convention (15.9.4), rounded once. |
| `interpolate`, linear | Since `spec-0.7.3`, stated: `v0 + ((v1 - v0) * (x - x0)) / (x1 - x0)`, in that order, each `+`, `-`, `*` and `/` a dialect operation rounded once, with the range rule, as above (15.13: dates in days, instants in seconds). A key equal to `x` gives its value unchanged. |
| `convert` | Since `spec-0.7.3`, stated: `x * f / t`, with `f` and `t` the exact factors of the units converted from and to (15.10), computed exactly and rounded once; `degC` to `K` is `x + 273.15` and `K` to `degC` is `x - 273.15`, one rounded addition each; `deg` and `1` go through `RAD_PER_DEG` (15.10); to the same unit, `x` unchanged. |

#### 15.9.3 Transcendental algorithms

`sqrt`, `exp`, `ln`, non-integer powers, `sin`, `cos`, `atan2` and `haversine` are defined by the named algorithms below. **Every step is at a working precision of 40 significant digits, half-even**; the 40-digit result is then rounded half-even to 34 and the range rule applied. The algorithm is normative: where its result differs from the correctly rounded value (a hard case near a rounding boundary), **the algorithm wins**. Python's `decimal` (mpdecimal) is the reference implementation for `sqrt`, `exp`, `ln` and powers; the vectors of kind `decimal` record its correctly rounded results beside the algorithm's and count the hard cases.

Constants, each the true value rounded half-even to the digits shown:

```
PI         = 3.141592653589793238462643383279502884197
HALF_PI    = 1.570796326794896619231321691639751442099
LN10       = 2.302585092994045684017991454684364207601
HALF_PI_60 = 1.57079632679489661923132169163975144209858469968755291048747
LN10_60    = 2.30258509299404568401799145468436420760110148862877297603333
RAD_PER_DEG = PI / 180, divided at 40 digits
```

The 60-digit constants are used only in argument reduction, where `x - n * C` is computed with the product exact and the difference rounded once to 40 digits.

- **SQRT-T40.** The exact square root truncated to 40 significant digits (an integer square root of the scaled coefficient), then half-even to 34. A negative argument is `E_FORMULA_DOMAIN`. Truncation makes a tie at digit 35 possible where the exact root is above it; half-even then keeps the even neighbour.
- **EXP-T48.** `abs(x) <= 300` (`E_FORMULA_RANGE` beyond). `n` = `x / LN10` rounded half-even to an integer; `r = x - n * LN10_60`; `S = sum of t_k` for `k = 0..47`, with `t_0 = 1` and `t_k = (t_(k-1) * r) / k`, each product and quotient rounded to 40, each addition rounded to 40; the result is `S * 10^n`.
- **LN-ATANH80.** `x > 0` (`E_FORMULA_DOMAIN`). `x = m * 10^k` with `1 <= m < 10`; when `m * m >= 10` (decided exactly), `m` is divided by 10 and `k` increased by 1. `z = (m - 1) / (m + 1)`; `ln m = 2 * sum of z^(2j+1) / (2j+1)` for `j = 0..79`, the powers by repeated multiplication with `z * z`; `ln x = ln m + k * LN10`.
- **POW-EXPLN.** For a non-integer `y`: `x > 0`: EXP-T48 of `y * LN-ATANH80(x)`, both at 40 digits before the final rounding; `x = 0` and `y > 0`: 0; `x = 0` and `y < 0`: `E_FORMULA_DIV_ZERO`; `x < 0`: `E_FORMULA_DOMAIN`.
- **TRIG-T24.** `abs(x) <= 1000000` radians (`E_FORMULA_DOMAIN`). `k` = `x / HALF_PI` rounded half-even to an integer; `r = x - k * HALF_PI_60`; `sin r = sum of (-1)^j r^(2j+1) / (2j+1)!` and `cos r = sum of (-1)^j r^(2j) / (2j)!` for `j = 0..23`, each term from the previous by `* r^2 / ((2j)(2j+1))` (or `/ ((2j-1)(2j))`); by `k mod 4`: `(sin x, cos x)` is `(sin r, cos r)`, `(cos r, -sin r)`, `(-sin r, -cos r)`, `(-cos r, sin r)`.
- **ATAN2-T32.** `atan2(0, 0)` is `E_FORMULA_DOMAIN`. `a = abs(y)`, `b = abs(x)`; `t = a / b`, or `b / a` when `a > b`; twice `t = t / (1 + SQRT40(1 + t * t))`, where SQRT40 is the 40-digit truncation of SQRT-T40; `A = 4 * sum of (-1)^j t^(2j+1) / (2j+1)` for `j = 0..31`; `HALF_PI - A` when `a > b`; then `PI` minus that when `x < 0`; negated when `y < 0`.

"Rounded half-even to an integer" (`n` in EXP-T48, `k` in TRIG-T24) applies to the 40-digit quotient. In LN-ATANH80, `m - 1` and `m + 1` are each at 40 digits before their quotient; in HAVERSINE, `dphi = (lat2 - lat1) * RAD_PER_DEG` and `dlambda` are each at 40 digits, and `R * 2` is formed before the product with the angle.

A term below a tenth of a unit in the 40th digit of the partial sum cannot change the sum, and every later term is smaller; an implementation may stop there, and the result is exactly that of the full term count.

The tests run 10,000 random cases per function against mpdecimal (`sqrt`, `exp`, `ln`, powers) and against 90-digit series (`sin`, `cos`, `atan2`); a difference larger than one unit in the 34th digit fails, and the number of hard cases is reported. A hard case is constructed for `sqrt` (`decimal/sqrt` holds it).

#### 15.9.4 Day counts

Since `spec-0.7.3` (D135). `year_fraction(from, to, convention)` first orders its dates: `D1` is the earlier and `D2` the later, so swapping the arguments never changes the result, the result is never negative, and equal dates give 0. `Y1`, `M1`, `d1` and `Y2`, `M2`, `d2` are their years, months and days of the month; `days` is the number of days from `D1` to `D2` in the proleptic Gregorian calendar; `L(y)` is 366 when `y` is a leap year (divisible by 4, and not by 100 unless by 400) and 365 otherwise; the last day of February is the 29th in a leap year and the 28th otherwise. Each convention defines an exact rational number, which is rounded once (15.9.1):

| Convention | The exact year fraction | As |
|---|---|---|
| `act/360` | `days / 360` | ISDA 2006 Definitions 4.16(e) |
| `act/365f` | `days / 365` | ISDA 2006 4.16(d) |
| `act/act_isda` | When `Y1 = Y2`, `days / L(Y1)`. Otherwise the days from `D1` to 1 January of `Y1 + 1` divided by `L(Y1)`, plus `Y2 - Y1 - 1`, plus the days from 1 January of `Y2` to `D2` divided by `L(Y2)`, summed exactly | ISDA 2006 4.16(b) |
| `30/360` | `(360 * (Y2 - Y1) + 30 * (M2 - M1) + (d2 - d1)) / 360`, after: if `d1` is 31 it becomes 30; then if `d2` is 31 and `d1` is 30, `d2` becomes 30. There is no rule for the end of February | ISDA 2006 4.16(f), bond basis |
| `30e/360` | The same quotient, after: if `d1` is 31 it becomes 30; if `d2` is 31 it becomes 30. There is no rule for the end of February, and none for a termination date | ISDA 2006 4.16(g), Eurobond basis |
| `30/360_us` | The same quotient, after three steps in this order: (1) if `D1` is the last day of February, then `d2` becomes 30 when `D2` is also the last day of February, and `d1` becomes 30; (2) if `d2` is 31 and `d1`, as it now is, is 30 or 31, `d2` becomes 30; (3) if `d1` is 31 it becomes 30 | Excel's `YEARFRAC` with basis 0 (US, NASD) |

The rules apply to the ordered dates, so in `30/360_us` the end-of-February rule looks at the earlier date. The three 30/360 conventions give 0 for some different dates (from the 30th to the 31st of a month, in each of them). `year_fraction` of two dates from 0001-01-01 to 9999-12-31 always passes the range rule.

### 15.10 Units, angles and distance

The checker gives every number a unit: a map from atoms to non-zero integer exponents. An atom is a literal unit of `units.md` (indivisible: `kWh`, `m/s` and `W/m2` are atoms) or `arg:<name>`, the value of a string argument of the function being defined. A declared unit maps in directly: a literal to its atom, `{"arg": "q"}` to `arg:q`, a rate `{"of": X, "per": Y}` to `X^1 Y^-1`. A read's unit is the callee's declared unit with its argument references replaced by the units of the expressions bound to them: a string literal that is a listed unit, a string argument of the caller, or a `let` name bound to one of those; anything else is `E_FORMULA_UNIT_UNKNOWN`. When the reference is to an open argument the slice's unit varies by member, and the slice can only be counted or filtered.

- `*` and `/` add and subtract exponents; `^` with an integer literal multiplies them, and a unit-bearing base with any other exponent is `E_FORMULA_EXPONENT`; `sqrt` halves even exponents.
- `+`, `-`, comparison, the branches of `if`, the variadic aggregates and `otherwise` need equal units (`E_FORMULA_UNIT_MISMATCH`). A read argument with a declared unit must receive it; the body's unit must equal the declared return unit (`E_FORMULA_RETURN_UNIT`).
- **Bare literals.** A number without a suffix is dimensionless in `*`, `/` and `^`, and takes its context's unit in `+`, `-`, comparison, `if`, `otherwise`, arguments and the return: `amount > 0`, `price + 10`. Against `percent`, `permille` or `bp` only `0` is accepted: `1 + r` with `r` in percent is an error (write `1 + r / 100 percent` or `convert(r, "1")`). A value declared in `1` is the identity in `*` and `/` but needs `1` on the other side of `+`.
- **Offset units.** In `+` and `-`: `degC - degC` is `K`; `degC ± K`, `degC ±` a bare literal, `K + degC` and a bare literal `+ degC` are `degC`; every other combination with `degC` is `E_FORMULA_UNIT_OFFSET` (so is `degC + EUR`). Comparisons of `degC` with `degC` or a bare literal are allowed; comparisons, `if`, `otherwise` and variadic aggregates mixing `degC` with another unit are `E_FORMULA_UNIT_MISMATCH`. Negation keeps `degC`. `degC + degC`, `*`, `/`, `^`, `mod`, `atan2` and `sqrt` of `degC`, and `sum` over `degC`, are `E_FORMULA_UNIT_OFFSET`; `mean`, `median`, `min`, `max`, `first`, `last`, lookups and interpolation are allowed. A weighted mean of temperatures goes through kelvin: `convert(sum(map(t(*), x -> convert(x, "K")) * w(*)) / sum(w(*)), "degC")`.
- **Time.** An instant plus or minus a number in `s`, `min`, `h`, `d` or, since `spec-0.7.3`, `wk` (a bare literal: `s`) is an instant, in whole microseconds (`E_FORMULA_DOMAIN`); an instant minus an instant is in `s`. A date plus or minus a number of `d` or, since `spec-0.7.3`, `wk` (a bare literal: `d`) is a date: `date + 7 d` and `date + 1 wk` are both the date seven calendar days later (D140), and the number of days, `n` for `d` and `7 * n` for `wk`, must be whole (`E_FORMULA_DOMAIN`: `date + 0.5 wk`); a date minus a date is in `d`. Results outside 0001-9999 are `E_FORMULA_RANGE`. **`mo` and `a` never move a date or an instant** (since `spec-0.7.3`, D140): they are UCUM's Julian month and year, lengths of time, not steps of the calendar, so a date or instant plus or minus a number in `mo` or `a` is `E_FORMULA_UNIT_MISMATCH`, and the error names the calendar step to use instead: `add_months(date, n)` (15.7) now, and the step function `step(date, "1M")` that `spec-0.8` plans. A date plus a number in `h`, `min` or `s` stays `E_FORMULA_UNIT_MISMATCH`, as before.
- **Integers, years and months** (since `spec-0.7.3`). An integer is a number in `1` (15.8); a year and a month are not numbers and have no unit. A year steps by a whole number in `a` and a month by a whole number in `mo` (15.8): on a year or a month label, `a` and `mo` count calendar years and months, and on a date or an instant they stay refused (above).
- **Angles.** Radians are dimensionless (`1`), as in SI; `deg` is listed. `sin` and `cos` take `1` or `deg`; `atan2(y, x)` takes two numbers of one unit and returns radians; `pi()` is `1`.
- **Other built-ins with bare numbers.** In `convert` a bare number is `1` (`convert(100, "deg")` is accepted, `convert(5, "m")` is a mismatch); `add_days` counts a bare number or `d` (a number in `1` is a mismatch); `add_months`, `round`'s `digits` and the arguments of `date` take dimensionless numbers; `count` of scalars does not unify their units.
- **`convert(x, "u")`** converts within a group by an exact factor: `1`, `percent`, `permille`, `bp`; `mm`, `cm`, `m`, `km`; `s`, `min`, `h`, `d` and, since `spec-0.7.3`, `wk` (7 d); and `degC` to `K` (+273.15) and back; `deg` and `1` by `RAD_PER_DEG` (at 40 digits, then 34). Since `spec-0.7.3`, stated: every other conversion is computed exactly and rounded once (15.9.2). Nothing else converts: in this revision none of the other units of `units.md` 2.5 to 2.7 does (`convert(x, "Mt")` of `kt` is `E_FORMULA_UNIT_MISMATCH`; the groups of mass, energy, power and volume are planned for `spec-0.8`), and `mo` and `a` never will.
- **HAVERSINE.** `haversine(lat1, lon1, lat2, lon2)` takes decimal degrees (`deg`, or bare) with `abs(lat) <= 90` and `abs(lon) <= 360` (`E_FORMULA_DOMAIN`) and returns metres on a sphere of radius R = 6371008.8 m: `phi = lat * RAD_PER_DEG`; `h = sin(dphi / 2)^2 + cos(phi1) * cos(phi2) * sin(dlambda / 2)^2` (clamped to [0, 1]); `d = R * 2 * atan2(SQRT40(h), SQRT40(1 - h))`, every step at 40 digits with the 40-digit forms of TRIG-T24 and ATAN2-T32; the result rounded half-even to millimetres (three decimals). `ellipsoidal_distance` is reserved for a later revision (`E_FORMULA_UNSUPPORTED`). The `point` metric of 1.3b dispatches to `haversine`; already now a slice keyed by latitude and longitude can be filtered by distance: `filter(f(lat: *, lon: *), (v, lat, lon) -> haversine(lat, lon, 51.5, -0.12) <= 20000 m)`.

A verifier never checks a value against its unit (7.1); all of this is checked at define time.

### 15.11 Error codes

Define-time codes are reported by `define` and the reference checker; evaluation codes by an evaluator. None is a verification code (10.2): no receipt is signed for a failed evaluation.

| Code | Rule |
|---|---|
| `E_FORMULA_SYNTAX` | Not a sentence of the grammar; a stray or unknown character. |
| `E_FORMULA_NUMBER` | A number literal not in canonical form. |
| `E_FORMULA_STRING` | A string literal unterminated, not NFC, with a control or unassigned character, or over 1024 bytes. |
| `E_FORMULA_DATE` | A date-shaped token that is not a real day. |
| `E_FORMULA_INSTANT` | An instant-shaped token not in canonical form or not a real time. |
| `E_FORMULA_UNIT` | A unit suffix, or the unit of `convert`, that is not a listed unit. |
| `E_FORMULA_NAME` | A qualified name, alias, variable or label that breaks 2.1-2.3. |
| `E_FORMULA_RESERVED` | `this`, `super`, a keyword as a name, a word with a capital, a period key, `.` after an expression. |
| `E_FORMULA_FORBIDDEN` | A forbidden function name called; the token is reported. |
| `E_FORMULA_DYNAMIC_NAME` | A call whose callee is not a name. |
| `E_FORMULA_AMBIGUOUS` | `-a^b` or `a^b^c` without parentheses; since `spec-0.7.3`, a bare number next to a year or a month in `+` or `-` (15.8). |
| `E_FORMULA_CHAIN` | Two comparisons chained. |
| `E_FORMULA_PLACEMENT` | `if`, `let` or `not` as an operand; `*` or a range outside a read; a lambda outside `map` and `filter`; provisional: the first argument of `for_each`, or the target of `follow` or `has_value`, that is not a read with an open argument (15.13), and `stop` where it may not stand (15.7). |
| `E_FORMULA_LIMIT` | A body over 1 MiB, nesting deeper than 256, more than 65,536 nodes. |
| `E_FORMULA_UNKNOWN_FUNCTION` | A bare call that is not a built-in. |
| `E_FORMULA_ALIAS` | An alias not in the alias map. |
| `E_FORMULA_UNRESOLVED` | A function name with no binding. |
| `E_FORMULA_UNKNOWN_NAME` | A variable not in scope. |
| `E_FORMULA_SHADOW` | A `let` name or lambda parameter equal to a name in scope, or two equal lambda parameters. |
| `E_FORMULA_ARITY` | A built-in with the wrong number of arguments; more positional read arguments than `order` lists. |
| `E_FORMULA_ARG_UNKNOWN` | A label the callee does not declare. |
| `E_FORMULA_ARG_MISSING` | A callee argument not bound. |
| `E_FORMULA_ARG_DUPLICATE` | An argument bound twice. |
| `E_FORMULA_ARG_ORDER` | A positional argument after a labelled one. |
| `E_FORMULA_POSITIONAL` | A positional argument in a read of a function without `order`. |
| `E_FORMULA_ORDER` | A formula descriptor without `order`. |
| `E_FORMULA_TYPE` | A type mismatch. |
| `E_FORMULA_SLICE_VALUE` | A slice where a scalar is required. |
| `E_FORMULA_UNIT_MISMATCH` | Units that must agree do not. |
| `E_FORMULA_UNIT_OFFSET` | An offset unit where only differences make sense. |
| `E_FORMULA_UNIT_UNKNOWN` | A unit that cannot be determined statically. |
| `E_FORMULA_EXPONENT` | A unit-bearing base with a non-literal exponent; a unit exponent; `sqrt` of an odd power. |
| `E_FORMULA_RETURN_TYPE` | The body's type differs from `signature.returns`. |
| `E_FORMULA_RETURN_UNIT` | The body's unit differs from the declared return unit. |
| `E_FORMULA_UNBOUNDED` | An open or non-enumerable argument over a function without an extent, or a slice of more than 1,048,576 cells (15.13). |
| `E_FORMULA_SLICE_BOUND` | A range over a boolean or blob argument. |
| `E_FORMULA_METRIC` | A metric lookup on a dimension without a metric; a bound in the wrong unit. |
| `E_FORMULA_ALONG` | A lookup or scan whose dimension cannot be chosen. |
| `E_FORMULA_JOIN` | An operator over two slices with different key names or types, or with keys of one name that can never be equal (15.13, provisional); since `spec-0.6.2`, also a `by` of `last_by` or `first_by` with an open argument that `slice` does not have, or has with another key type (15.13); provisional: the like in `group`, `for_each` and `follow`, and an object compared with the key of other classes only (16.3). |
| `E_FORMULA_LAMBDA_PARAM` | A lambda parameter after the first that is not an open argument; provisional: one open argument named by two parameters. |
| `E_FORMULA_LAMBDA_READ` | A cell read inside a lambda. |
| `E_FORMULA_ENUM` | An enumeration argument not a literal from its list; provisional: a text of `stop` that is not a string literal, or is empty. |
| `E_FORMULA_TX_ARG` | The first argument of `asof(cell, T)` or `versions` is not a single-cell read. |
| `E_FORMULA_UNSUPPORTED` | Parsed but not in this revision: key-set arguments, the `point` metric, `ellipsoidal_distance`, `spline`. |
| `E_FORMULA_INPUTS` | A descriptor's `inputs` differs from the derived set. |
| `E_FORMULA_NOT_CANONICAL` | A descriptor's body is not the print of its AST. |
| `E_FORMULA_METHOD` | Since `spec-0.5.0` (16.3): a class read used as a value; a method the class does not have, or whose name `<class>/<method>` is not bound to the class's method hash; `super` without a parent; an extension method that does not take the class keys first. |
| `E_FORMULA_DISPATCH` | Since `spec-0.5.0` (16.6): at define, a dispatched method whose signature (keys taken away) differs between the classes of the set. At evaluation only when `<class>/m` is bound to another hash than the class's method `m` (a binding changed since define), in place of the define-time `E_FORMULA_METHOD` that 15.8 would give: then it is the mesh's failure, as the other non-fault codes (15.12). `<class>/m`, or the class, not bound as of the read is `E_FORMULA_UNRESOLVED` (15.8, 15.12). A value outside the set is `E_FORMULA_DISPATCH_KEY`. |
| `E_FORMULA_KEY` | Since `spec-0.5.0`: at define, a literal key or literal string argument not canonical under its key's or argument's normalisation (16.4, 7), or a literal object key that is malformed (16.5). Fault, at evaluation: a computed string argument not canonical under its argument's `key_normalisation` (7). |
| `E_FORMULA_DIV_ZERO` | Fault: division or `mod` by zero; zero to a negative power. |
| `E_FORMULA_DOMAIN` | Fault: an argument outside an operation's domain. |
| `E_FORMULA_RANGE` | Fault: a result outside the canonical forms. |
| `E_FORMULA_EMPTY` | Fault: an aggregate that needs members over an empty slice (catchable). |
| `E_FORMULA_ABSENT` | Fault: a lookup with no qualifying member; a computed slice with a member without value; provisional: a member with nothing to join in `group`, `follow` or `for_each` (15.13) (catchable). |
| `E_FORMULA_FUTURE` | Fault: `asof(c, T)` or `versions(c, f, T)` with `T` after the evaluation asof. |
| `E_FORMULA_DISPATCH_KEY` | Fault, since `spec-0.5.0` (16.6): a value dispatched on that is not the key of an object of a class in the dispatch set: a malformed key encoding, a key of another class, or keys that are not its class's. |
| `E_FORMULA_STOP` | Fault, provisional: a formula said that there is no value (`stop`, 15.12). Never caught. |
| `E_FORMULA_NOT_COVERED` | A single-cell read with no value as of the asof: the cell has none either. |
| `E_FORMULA_BUDGET` | Fuel exhausted. |
| `E_FORMULA_CYCLE` | A cell reappears on the evaluation stack. |
| `E_FORMULA_DEPTH` | Evaluation deeper than the evaluator's limit. |
| `E_FORMULA_BLOB_UNAVAILABLE` | `text_of` cannot obtain the blob's content (15.7). Since `spec-0.4.2`. |
| `E_WHATIF_NO_SOLUTION` (since `spec-0.6.0`, 5.9) | A request fault, not a formula fault: a `whatif` `solve` found no value of `vary` within its bounds and fuel. It is the `fault` of a `not_covered` answer to a request with `solve`, never a cell's fault, and not a verification result. |

### 15.12 Evaluation

**Order.** Evaluation is strict and left to right, except: `if` evaluates only the chosen branch, `and` and `or` short-circuit, `otherwise` evaluates its fallback only on absence, and `let` always evaluates its value first. The lineage is exactly the reads performed, so this order is part of the semantics; the first fault in it is reported.

**Faults and absence.** A fault gives the cell no value. The faults are a closed list, the codes marked "Fault" in 15.11: `E_FORMULA_DIV_ZERO`, `E_FORMULA_DOMAIN`, `E_FORMULA_RANGE`, `E_FORMULA_EMPTY`, `E_FORMULA_ABSENT`, `E_FORMULA_FUTURE`, and since `spec-0.5.0` `E_FORMULA_KEY` (at evaluation) and `E_FORMULA_DISPATCH_KEY`, and (provisional) `E_FORMULA_STOP`. Like every fault, they are properties of the cell: an evaluator memoizes them as it memoizes a value. A mesh answers `not_covered` with the fault in the envelope's `fault` member (5.5), so that it is not mistaken for missing data. Since `spec-0.7.0` (R1), a stored cell whose latest version as of the evaluation asof is a withdrawal has no value: read alone it is `E_FORMULA_NOT_COVERED` (as any cell with no receipt, 15.11; like it, it is not caught by `otherwise`), and a withdrawn member is not a member of a slice (15.13), so `at` of it is `E_FORMULA_ABSENT`. `E_FORMULA_NOT_COVERED` is plain `not_covered`. `E_FORMULA_BUDGET`, `E_FORMULA_CYCLE`, `E_FORMULA_DEPTH` and `E_FORMULA_BLOB_UNAVAILABLE` are the mesh's failures: an `error` envelope with `E_EVAL_UNAVAILABLE`. So is every other evaluation code that is neither a fault nor `E_FORMULA_NOT_COVERED` (since `spec-0.4.1`, stated): `E_FORMULA_UNRESOLVED` for a name with no binding as of the time it is read (a `T` before the binding began), `E_FORMULA_UNSUPPORTED` for a callee in a language the mesh cannot evaluate, and a define-time code reported at a read of a rebound callee (15.8). One is answered with its own code (provisional): a stored value of another type than its function declares is an `error` envelope with `E_RETURN_TYPE` (8.1). None of them is a property of the cell's value, so none is a `fault`. `otherwise` catches only `E_FORMULA_EMPTY` and `E_FORMULA_ABSENT`, absences that the slice lineage proves; a single-cell read with no value cannot be caught (a receipt cannot list an absence), but `otherwise(at(f(*), k), 0)` can.

**What `otherwise` catches.** It looks at the code that reaches it, and that is not always the code of what went wrong: a slice of a computed function with one member without a value is `E_FORMULA_ABSENT` as a whole (15.13), whatever that member's own fault was. So **a fault that cannot be caught where it happens can be caught one list further up**, and the fallback then stands for a mistake as well as for an absence. For a computed function `f` with an extent, `f(k: 2)` failing as the first column says:

| `f(k: 2)` gives | `otherwise(f(k: 2), 7)` | `otherwise(sum(f(k: *)), 7)` | `g()` = `sum(f(k: *))`, `otherwise(g(), 7)` |
|---|---|---|---|
| `E_FORMULA_EMPTY`, `E_FORMULA_ABSENT` | 7 | 7 | 7 |
| any other fault: `E_FORMULA_DIV_ZERO`, `E_FORMULA_DOMAIN`, `E_FORMULA_RANGE`, `E_FORMULA_FUTURE`, `E_FORMULA_KEY`, `E_FORMULA_DISPATCH_KEY` | that fault | **7** | **7** |
| `E_FORMULA_NOT_COVERED`: it reads a recorded cell that is not there | `E_FORMULA_NOT_COVERED` | **7** | **7** |
| `E_FORMULA_STOP` (provisional) | the stop | the stop | the stop |
| a failure of the mesh: `E_FORMULA_BUDGET`, `E_FORMULA_CYCLE`, `E_FORMULA_DEPTH` and the like | that failure | that failure | that failure |

`count`, `min` and every other aggregate and lookup do as `sum` does, since the read fails before they begin. Over an empty slice, `sum` and `count` do not fail at all: they are 0, and the fallback is not used. Therefore: put `otherwise` as near as possible to the absence it is meant for, inside the function `f` and not around the list; and where a figure must not be given, write `stop`.

**A formula that stops** (provisional). `stop(text)` gives its cell no value, as a fault does, and **nothing catches it**: not `otherwise`, not a slice, not a figure above. A cell that reads a cell that stopped has stopped too, with the same `text` and the same `cell` (5.5), and also when that cell is another mesh's (9.6). It is for what must not be passed over: books that do not balance, an index that misses a row. For an absence that a reader may fill, leave the value absent.

- **In a body.** `if rows_missing(company: company) = 0 then 0 GBP else stop("The index misses a row: ask rows_missing")`. The branch that is not chosen does not stop. The text is written out, never put together, so that it can be read in the definition, tested (7.2), and says nothing about the data of a cell the reader may not see: ask the check itself for its figures.
- **In a list.** A slice of a computed function with a member that stops is that stop, not `E_FORMULA_ABSENT`; with several, the first in key order.
- **An ordinary fault does not hide a stop in the same list.** A function **can stop** when its body has a `stop`, or when it reads a function that can: by a name, any function bound to it as of A or before; by a pin, that function. A name of another host with no binding here is taken as one that can, since what that mesh's function reads is not known here (9.6). A calculation asked by its text and a run of a function's tests (7.2) take such a name as one that cannot: they work out every cell from the functions they hold, so no stop can come to them by a name without a binding. In a slice of a function that can stop, a member without a value does not end the read: the members after it are evaluated and charged as if it had one, and only when none of them stops is the read `E_FORMULA_ABSENT`. In a slice of any other function the first member without a value ends the read, as before (15.13), so no formula there is today takes other steps or gives another answer.
- **What that costs.** The steps of the whole list instead of those up to the first fault. When the fuel runs out on the way, the answer is `E_FORMULA_BUDGET`, the mesh's failure, and not the fallback: a list that has not been looked through is not known to be without a stop. The absence that is then caught rests on every member of the list, not on the one that failed: they all count for the receipt's `asof` (8.2 rule 2), and an implementation that keeps a figure MUST work it out again when any of them changes.
- **What is not evaluated does not stop.** Evaluation is strict and in order (**Order**), and an ordinary fault ends an expression there: in `otherwise(sum(a(k: *)) + check(), 7)`, when the sum is absent, `check()` is not read and the answer is 7. Put the check outside: `check() + otherwise(sum(a(k: *)), 7)`.
- **Receipts.** A cell that stopped has no receipt, and no cell above it. A receipt made before stays what it was: true as of its `asof`. A mesh MUST NOT give it as `stale` in place of the stop, for it knows the current answer. A verifier that recomputes and reaches a stop treats it as any fault. An implementation MAY keep a stop as it keeps a value or a fault.
- **An older evaluator** refuses the body: at define with `E_FORMULA_UNKNOWN_FUNCTION`, and it cannot evaluate a stored one. **An older client** refuses the envelope with `E_ENVELOPE`, for a fault and a member it does not know. Neither gives a figure. No body, hash, receipt or answer there is today changes.

**Cycles** (since `spec-0.6.0`). The cycle check is keyed on the cell together with the instant it is read as of: a read of `c` through `asof(c, T)` at an earlier `T` is not a cycle, so a rebind that reads the old value (the feedback pattern of the decision log, 19 Nov) evaluates. A cycle that remains is reported as an `error` with `E_EVAL_UNAVAILABLE`, naming its path and the fixes it admits (5.5).

**`asof()`.** A body that contains `asof()`, or `latest` with a bound, is **asof-dependent**; the checker derives this statically. Its computed receipt's `asof` SHOULD be the evaluation asof (the request's `asof`, or the clock reading of the request), so that it recomputes there. Such receipts are one per requested asof, not one per version: the engine must not reuse one for another asof, and a mesh MUST NOT serve one as `ok` for a requested `asof` other than its own (5.5). Prefer a valid-time argument at a declared cadence to `asof()`.

**Fuel.** Fuel is normative, so that every evaluator exhausts a budget at the same point:

| Work | Fuel |
|---|---|
| each AST node evaluated | 1 |
| a single-cell read | 1, besides its node (the read inside `asof(c, T)` is not a node: only its arguments are) |
| a slice read | 1 + members, charged after the members are obtained (so a computed member's fault is reported first) |
| an aggregate over a slice of n members | n (`median`: n × the bit length of n); over scalars, only its nodes |
| a lookup over n members | n |
| `scan` over n | n |
| `group` over n members of `slice` (provisional) | n (`median`: n × the bit length of n) |
| `follow` and `has_value` over n members of `link` (provisional) | n |
| `for_each` (provisional) | nothing besides its node: the lists as they are, and the read as a slice read |
| `where` (provisional) | 1 + the members **that have the value**, as a slice read; nothing for the cells that do not |
| `stop` (provisional) | nothing besides its node: its text is not an evaluated node |
| `window` with width w over a group of n members | (n - w + 1) × w: w for every member with w - 1 predecessors |
| `x ^ n`, `n` an integer | abs(n), after the operands are evaluated |
| a non-integer power | 130, after the operands are evaluated |
| `sqrt`, `exp`, `ln`, `sin`, `cos`, `atan2`, `haversine` | 10, 50, 80, 50, 50, 60, 400, charged at the call, before the arguments are evaluated (`ln(1 / 0)` with fuel 50 is `E_FORMULA_BUDGET`) |
| `upper`, `lower`, `trim`, `concat`, `remove_chars` | 1 + bytes of the result / 64, rounded down |
| `text_of` | 1 + bytes of the content / 64, rounded down, charged when the content is obtained, before it is decoded |
| a business day | 1 for every day examined while stepping or rolling (a modified following that falls into the next month counts the days of both directions) |

Free: enumeration literals (`method`, `convention`, `roll`, `weekend`, the unit of `convert`, the aggregate of `scan`, `window` and, provisional, `group`, `along`; provisional: the text of `stop`) and lambda nodes, which are not evaluated nodes (a lambda's body costs per member); the read inside `versions`, whose arguments are nodes. A name's binding is relied on (8.2 rule 2) as soon as a read of it is attempted, even when the read then fails: `otherwise(sum(f(*)), 0)` over a slice with a faulting member has the binding start of `f` among its `asof` candidates.

Fuel is per request and covers the computed inputs it evaluates. In a `whatif` request of several cells each cell has its own (5.9, provisional).

**What was finished at the limit may be kept** (provisional). A request that runs out of fuel answers as before, `E_FORMULA_BUDGET`, and gives no value. The evaluator MAY then store the computed cells the request had finished, each with its receipt, exactly as a request that ends stores them; the cell at which it stopped, and those waiting for it, are not stored. It may keep only some of them, but a cell only with every computed input it reads. A cell so kept is held like any other: a later request that may use it (8.5) does not evaluate it and is not charged for it, so the same request asked again goes on from there, and may end. Whether a request is answered within its fuel may therefore depend on what was asked before; its value never does. Nothing is kept by a scenario (5.9), or by a read as of a past instant where the evaluator stores nothing for such reads. An evaluator that keeps nothing conforms. A mesh open to anyone should weigh that such a request then writes to its store at each try.

Refused at define time: open arguments over functions without an extent, ranges that cannot be enumerated or that enumerate more than 1,048,576 cells, and the size limits of 15.3.

### 15.13 Slices and slice-as-lineage

**Writing a slice.** A read with at least one argument `*` or `[lo..hi]` is a slice. Range ends are expressions of the argument's type, inclusive; `lo > hi` in a written range is `E_FORMULA_DOMAIN`.

**Membership as of the evaluation asof A.** For a stored function, the cells of the function name, with the function hash it resolves to as of A, whose arguments match (bound arguments equal, ranges containing) and which have a version answering as of A that is not a withdrawal (since `spec-0.7.0`, R1: a withdrawn cell has no value, is not a member, and is not in the lineage); each member's value is that version's. For any other language, the cells of the declared extent (7) within the pattern; every one must have a value as of A, or the read is `E_FORMULA_ABSENT` as a whole. They are evaluated in key order (below), and the first without a value ends the read: no later member is evaluated or charged (since `spec-0.4.1`, stated; the vector `formula-eval/member-fault-caught` uses fuel 7). Provisional: unless the function can stop; and a member that stops makes the read `E_FORMULA_STOP`, never `E_FORMULA_ABSENT` (15.12).

**In a scenario** (5.9, provisional) membership is that of the recorded cells with the overrides in place: every stored slice has its members as of A, without each cell of which an override says that it holds nothing, and with each cell given a value whose arguments match, once, whichever slice the override names. The same holds for a `where` (the value that counts is the one the scenario gives the cell) and for the cells read at the keys of a `for_each`: a key with no cell in the scenario is `E_FORMULA_ABSENT`, as it is in the books.

**Withdrawals that leave a member out** (since `spec-0.7.0`, D123). A cell of a stored slice whose latest version as of A is a withdrawal is not a member, and that withdrawal counts for time (8.2): the receipt's `tx` and `asof` are at least its `tx` and `asof`, though it is not an input. The reason is the re-evaluation of 10.1 step 7.6: a verifier evaluating as of the receipt's `asof` must see the same members. Had the receipt's `asof` been before the withdrawal, the cell would still be a member there, and the receipt would report `E_INPUT_SUPERSEDED` though it is not wrong. A withdrawal outside the slice's range is not a candidate.

**Extents.** An open argument over a function whose `lang` is not `stored`, without an `extent` for that argument, and not given by a list (below), is `E_FORMULA_UNBOUNDED` at define time; a range over such an argument is allowed for `date` and integer-valued `number` arguments (enumerated daily, or by 1), and since `spec-0.7.3` for `integer`, `year` and `month` arguments (by 1, yearly, monthly), and is otherwise `E_FORMULA_UNBOUNDED`; a range over a boolean or blob is `E_FORMULA_SLICE_BOUND`. A stored function's extent is its recorded cells: an unbounded slice over a long stored history is accepted and limited by fuel.

**Order.** Members are ordered by key tuple: the open arguments in ascending name order, each compared in its type's order (numbers and integers numerically, dates, instants, years and months chronologically, strings by code point, `false` before `true`). `first`, `last`, scans and lookups use it.

**Empty slices.** `sum` is 0 and `count` 0; other aggregates are `E_FORMULA_EMPTY` and lookups `E_FORMULA_ABSENT`.

**Lookups** work along one dimension: the only open argument; otherwise the only open valid-time argument; otherwise the one named by `along` (`E_FORMULA_ALONG`). The other open arguments are group keys: a lookup over a k-dimensional slice gives a (k-1)-dimensional slice of the groups where it found a member, or a scalar when k = 1. The metric comes from the dimension's type: instants a duration (bound in `s`, `min`, `h`, `d` or, since `spec-0.7.3`, `wk`), dates days (`d`, or `wk`), numbers the absolute difference in their unit, integers (since `spec-0.7.3`) as numbers in `1`; strings, booleans and blobs have none, and nor in this revision do years and months, which are ordered but have no metric: `at`, `latest` without a bound, `first`, `last`, scans and windows work along them, and so, since they need only the order, `last_before` and `first_after` work along them (the member at or before, or at or after, the key: a year, or a bare literal from 1000 to 9999, or a month); `nearest`, `within`, `interpolate` and a bound are `E_FORMULA_METRIC`, as for strings. **A bound narrows the read**, and the narrowed slice is what lineage records: `last_before(f(*), x, b)` reads `f([x - b..x])`; `first_after` `[x..x + b]`; `nearest`, `within` and `interpolate` `[x - b..x + b]`; `latest(s, b)` `[asof() - b..9999-12-31T23:59:59.999999Z]`; ends rounded inward to the key's precision and clamped to the type's range. Step interpolation is `last_before` within the bound: it needs no member after `x`. Linear interpolation is `v0 + ((v1 - v0) * (x - x0)) / (x1 - x0)` as dialect operations (instants in seconds, dates in days), from the members at or before and after `x`, both within the bound; an exact key gives its value.

**Joins.** `+ - * /` between two slices with the same open argument names and key types is an inner join on keys; between a slice and a scalar, the scalar applies to every member.

**Ordering one slice by another** (since `spec-0.6.2`, D112). `last_by(slice, by)` and `first_by(slice, by)` give, in each group, the member of `slice` whose `by` value is the greatest (`last_by`) or the least (`first_by`). The open arguments of `by` are the **ordering dimension**: each is an open argument of `slice` of the same key type (otherwise `E_FORMULA_JOIN`), and the other open arguments of `slice` are **group keys**, as for lookups. Each member of `slice` is joined to the member of `by` with the same values for `by`'s open arguments, an inner join: a member with no such member of `by` is not a candidate. The `by` values must be orderable, as for `min` and `max` (numbers, dates, instants and strings): booleans and blobs are `E_FORMULA_TYPE`, and a `by` whose unit varies by member is `E_FORMULA_UNIT_UNKNOWN`. On a tie, `last_by` gives the later member in key order (**Order**, above) and `first_by` the earlier one. A group with no candidate is left out of a slice result; a scalar result (no group keys) with no candidate is `E_FORMULA_ABSENT`, as for lookups. The dimension is dropped from the result, and the group keys remain, as for a lookup: a slice over them, or a scalar when there are none. Both slices are read, so each is an `inputs` entry (the lineage above; the same slice read twice is one entry), and fuel is charged as for the two reads (15.12): the nodes, and one plus the members of each slice, with nothing extra for the ordering itself. A scalar aggregate over the result is charged as always. The printer writes both arguments positionally, as `last_by(a, b)`. The SEC's figure from the latest filing is `last_by(relay/sec.gov/company_fact(cik: c, concept: k, unit: u, accession: *, period_start: s, period_end: e), relay/sec.gov/filing/filed(accession: *))`: `filed()` is the method of the class `relay/sec.gov/filing`.

**A slice at the keys of a list** (provisional, the class layer). `for_each(read, list, ...)` is the slice `read` whose cells are those at the keys of the lists. `read` is a read with at least one open or ranged argument (`E_FORMULA_PLACEMENT`), and each `list` a slice of any kind (`E_FORMULA_TYPE`). The open arguments of a list are open or ranged arguments of the read, of the same type and unit, and all lists have the same ones (`E_FORMULA_JOIN`, also by **Keys that can never be equal**). The read's other open arguments follow **Extents**: its cells are each key of the lists with each of their values. The values of the lists are not used, and a key in several lists counts once. A key outside a range of the read is left out. The result has the type and the keys of the read.

The lists are evaluated first, from left to right, then the read's own arguments, then its cells in key order. **Every cell must have a value as of A**, or the read is `E_FORMULA_ABSENT` as a whole, and the cells after the first without a value are neither evaluated nor charged (unless the function can stop, 15.12). To leave objects out, narrow the list, so that the body says which: `for_each(row/total(row: *), filter(row/net(row: *), n -> n > 0))`. Of a stored function the whole slice is read, and is the lineage entry, and the members at the lists' keys are taken from it, **unless every list is written as a `where`** (below; a `let` name that stands for one is not): then only the cells at the lists' keys are read, charged and listed, as for a computed function. Either way a key of the lists has a value when at least one recorded cell stands at it.

**The rows whose value is this** (provisional). `where(read, value)` is the slice of the members of `read` whose value is `value`: `where(row/date(id: *), day)` is the rows dated that day. `read` is a read of a stored function with at least one open or ranged argument (`E_FORMULA_PLACEMENT` when it is not such a read, `E_FORMULA_UNBOUNDED` when the function is computed). `value` is an expression of the function's return type and unit, as `=` would take it (`E_FORMULA_TYPE`, `E_FORMULA_UNIT_MISMATCH`; a unit that varies by member is `E_FORMULA_UNIT_UNKNOWN`), and not a `blob` (`E_FORMULA_TYPE`). Equal means the same typed scalar (4.1); there are no ranges and no patterns of values. The read's arguments are evaluated first, then `value`, then the read. The result has the keys, type and unit of `read`; when no row has the value it is an empty slice, not a fault.

It gives what `filter(read, x -> x = value)` gives, but for one case: a row recorded with a value of another type than the function declares (8.1) does not have the value, so `where` passes over it, and `filter` is `E_RETURN_TYPE`. The difference is what it rests on: `filter` on every row, `where` on the rows that have the value. The other columns of those rows are read with `for_each`: `sum(for_each(row/amount(id: *), where(row/date(id: *), day)))`. A row with that date and no amount makes this `E_FORMULA_ABSENT`, never a smaller sum. A lookup's bound does not narrow a `where`, as it does not narrow a `filter`: the entry lists all the rows that have the value.

**What a `where` rests on** (provisional). Its lineage entry is a slice entry: the slice object is the value slice (4.4), the members are the receipts of the rows that have the value. It says that as of the receipt's `asof` **these cells and no others** of the slice had this value. That each one listed has it is checked (10.1 step 7.5); that none is missing is the signer's statement, as for every list (8.2).

**A row that comes in is named by nothing** (provisional). When a row moves from one day to another, the figure of the old day lists it. The figure of the new day does not: no receipt, member or hash leads from the row to the figure that must now change. Such a figure is therefore found by value, not by member. **What a cell answers changes two value slices: that of the value it had before, and that of the value it has now**, for every `cell` slice the cell belongs to. (There is only one when the cell is new or withdrawn, or when both values are the same: then the slice has another receipt for the same row.) Whoever reuses a figure MUST treat an entry of either slice as changed, and one that does not know the value before MUST determine the slice again. An implementation that follows members alone serves a wrong figure without a word.

What counts is which version answers, not when it was stored, and **both values are taken at every time at which another version now answers**, not as of now alone. A version whose `asof` has come changes the two slices then. A version recorded late, between two others, changes the slice of its own value although as of now the cell answers what it did: the row was there for a while, and its departure counts (below). A version that answers in the place of a departure changes the time of the slice departed from too. The slices of all the values that the cell's versions have recorded, the new one included, are always enough.

**A row that has left counts for time** (provisional). The receipt of the old day no longer lists the row, yet it is true only since the row left. For each cell of the slice that does not have the value as of A but had it as of an earlier time, the version or withdrawal that first answered after the last one with the value is its **departure**, and its `tx` and `asof` count as an input's do (8.2). What the cell did after that does not. Without this, the receipt evaluated again as of its own `asof` would find the row still there.

**Only the licences of the rows listed count** (provisional, 8.5). A restricted row with another value restricts nothing here, and nor does one that has left. So whoever may ask for every value learns that a restricted row is under none of those they may see. A publisher who must not have that known records every row of the function under the restricted licence, not that row alone, or publishes figures made with `filter`, which rests on every row. A value that no row has is an empty list, which no licence restricts (8.5 step 1), so even then it is known to have none.

The other columns count by the rows listed too: of `for_each(row/amount(id: *), where(row/date(id: *), day))`, the licences of the amounts of that day's rows, and no other amount's.

**Older verifiers and price** (provisional). The receipt's own form is unchanged. A verifier that does not know value slices accepts it at level `signed`; recomputing, it stops at the manifest with `E_SCHEMA`, and it cannot take the entry for another slice, whose id differs. An older evaluator refuses the body with `E_FORMULA_UNKNOWN_FUNCTION`. No receipt, hash or body there is today changes. Fuel is charged for the rows found, not for those searched (15.12): how they are found is the implementation's, and one without an index by value is slower, not different.

**Slices over a class's objects** (provisional, the class layer). An open or ranged class key of a computed method ranges over the class's objects. When a formula is defined, a read of `N/m` that would be `E_FORMULA_UNBOUNDED` for a class key, where `N` is a class with `extent.objects_from` (16.1) and `m` its computed method that takes all its keys, but not the function being defined, becomes `for_each(N/m(...), N/x(...), ...)`, with one list for each method `x` that `objects_from` names, in that order, read with the same key arguments (an inherited `x` as `D/x`, 16.3). So `sum(account/balance(company: company, number: *, as_at: as_at))` is stored as `sum(for_each(account/balance(as_at: as_at, company: company, number: *), account/name(company: company, number: *)))`. The canonical body holds the lists written out: the function's hash fixes them, its receipt names them as inputs, and a class defined again with another list reaches a formula only when the formula is defined again. A read that is accepted without this rule is never changed. **So a range over a number, an integer, a date, a year or a month counts every value in it** (**Extents**) and does not ask the list: `sum(invoice/total(number: [1..200]))` reads the invoices 1 to 200, and if there is no invoice 57 it is `E_FORMULA_ABSENT`. `sum(invoice/total(number: *))` reads the invoices that the class lists, whatever their numbers; to take those from 1 to 200, narrow the list: `for_each(invoice/total(number: *), invoice/name(number: [1..200]))`. The first argument of a `for_each`, and the target of a `follow` or `has_value`, are left as they are written.

**Keys that can never be equal** (provisional, the class layer). An open argument that declares `classes` holds an object's key, and one that does not holds a plain string, so a join of the two would match nothing and its sum would be 0 without a word. Wherever two slices are joined (an operator, `last_by`, `first_by`, `group`, a read and its list), two open arguments of one name, both strings, join only when both declare `classes` with a class in common, or neither declares any; otherwise the formula is `E_FORMULA_JOIN` when it is defined, naming the argument and what each side holds. The key `by` of a group holds what the values of `by` hold: object keys of the classes a link names, or plain strings; where an expression hides a link (**Following a recorded link**, below), what it holds is not known and nothing is refused. In `at`, the key is held to the same rule when it is an argument or a read that declares `classes`; any other key, a plain string argument included, is looked up as it is. This is checked when a formula is defined, never when a stored body is evaluated or its receipt checked, so a formula accepted before keeps its value and its receipts. To bring a link and a plain key together, use `follow`, or declare the class on both.

**Groups** (provisional, the class layer). `group(slice, by, aggregate)` joins each member of `slice` to the member of `by` with the same values for `by`'s open arguments, with the rule of `last_by` for them (`E_FORMULA_JOIN`). **A member of `slice` with no such member of `by` is `E_FORMULA_ABSENT`,** unlike in `last_by`: a figure left out of a total would not show. To leave members out, filter `slice` first. The members with one value of `by`, and one value of each other open argument of `slice` (the group keys), form a group. The result has one member for each group: its value the aggregate of the group's values in key order, its key the value of `by` under the name `by`, with the group keys. `by`'s values may be of any type but `blob` (`E_FORMULA_TYPE`), and a `by` whose unit varies by member is `E_FORMULA_UNIT_UNKNOWN`. A group key named `by` is `E_FORMULA_JOIN`. An empty `slice` gives an empty slice. The key `by` is not a valid-time argument. So the balance at the end of each day that has a movement is `scan(group(movement, date, sum), sum)`.

**Whether a value is recorded** (provisional, the class layer). `has_value(link, target)` takes what `follow` takes, with the same rules for the two, and gives for each member of `link` a boolean: whether `target` has a member at the thing it names. Its lineage is the same two slices, so a receipt proves an absence as it proves a value: by the list in which it is not found. A formula that leaves members out by it says so in its body.

**Following a recorded link** (provisional, the class layer). `follow(link, target)` is a slice with the keys of `link`: each member's value is the value of `target` at the thing the member names. `link` is a slice of strings, and `target` a read of a stored function with at least one open argument (`*` or a range) (`E_FORMULA_PLACEMENT` when it is not a read, `E_FORMULA_UNBOUNDED` when it is computed). Two forms, by the type of `link`'s values:
- **An object** (`link`'s return declares `classes`): the value is an object key (16.5), and its keys give the arguments of `target` of the same names. Each class that `link` may name has exactly the arguments of `target` as its keys, open and bound, with the same types (`E_FORMULA_JOIN`): a key the target did not take would let two things fall together. Where `target` binds a key to another value than the object's, there is no member of `target` for it.
- **A plain string**: `target` has exactly one open argument, a `string` that declares no `classes` (`E_FORMULA_JOIN`), and the value is its key. A link that declares classes is never read as a plain string: where an expression hides them, the formula is `E_FORMULA_JOIN`. The classes are seen through a read, a `let` name, the target of a `follow`, and the first argument of `filter`, `last_by`, `first_by`, `for_each` and `where`; every other expression over a recorded link (`map`, `scan`, `latest`, `group` and the like) hides them.

A member of `link` with no member of `target` is `E_FORMULA_ABSENT`, for the same reason as in a group. The classes are looked at when the formula is defined and never at evaluation: an object key says its class and its keys by itself (16.5), so the value rests on the two slices alone. The result has `target`'s type and unit; it joins with any slice over `link`'s keys. A value of `link` that is not an object key of a class the link may name is `E_FORMULA_DISPATCH_KEY`. Its lineage is the two slices as they are read, each an entry. `follow(row/document(company: company, row: *), document/date(company: company, document: *))` is the date of each row's document.

**Answering.** The version of a stored cell answering as of a time A is the receipt of that cell (with the function hash its name resolves to as of A) with the latest `tx` among those whose `tx` and `asof` are at or before A.

**Transaction-time reads.** `asof(c, T)` reads the version of `c` answering as of `T` (T after A: `E_FORMULA_FUTURE`); it is an ordinary single-cell input whose `asof` is at or before `T`, and `c`'s function name resolves as of `T` (a `T` before its binding began is `E_FORMULA_UNRESOLVED`). `versions(c, from, to)` is a version slice of the stored cell `c`. In both, the times are evaluated, and `E_FORMULA_FUTURE` reported, first; then the cell's arguments; then its name is resolved (as of `T` for `asof(c, T)`). So `asof(f(x: text(1 / 0)), T)` is `E_FORMULA_DIV_ZERO` even when `T` is before `f`'s binding began.

**Lineage.** A slice read is one `inputs` entry (8.1): `slice:<slice id>:<members hash>`, where the slice id is SHA-256 of the slice object's canonical bytes (4.4: a cell object with `*` or range objects, a version slice `{"cell", "from", "to"}`, or, provisional, a value slice `{"cell", "value"}`) and the members hash is SHA-256 of the canonical bytes of the JSON array of the member receipt hashes, ascending (for an empty slice, of `[]`). The same slice read twice is one entry. Its **manifest**, `{"members": [...], "slice": {...}}`, is fetched by the entry; a mesh SHOULD serve it at its mesh document's `manifest` endpoint (9.6), by default `https://<mesh>/manifest/<slice id>/<members hash>`, as `application/json` (since `spec-0.4.2` the only manifest path); members are fetched as receipts by hash. For a read of a computed function in `over` the slice object is that of the read, with its `*`, and the members are the cells at the lists' keys (provisional; of a stored function the entry is that of the whole slice read, as for any read of it, unless every list is a `where`: then as for a computed one): the lists are entries of their own, so the members follow from the body and the lists' entries, not from the slice object alone, and two reads of one function over two lists are two entries of one slice id.

### 15.14 Excel compatibility

Excel's ranges are slices and Excel's positions are keys: a criteria column becomes an argument of the function that holds the values. Every supported or partial row has a vector (`excel/<function>`) showing equivalence on a sample input. The vectors are **documentation-derived**: each cites the Microsoft documentation page it follows (`doc`), uses inputs on which Excel's binary doubles give the exact decimal result, and compares irrational results after `ROUND`; no Excel was run. The FIND vector cites Microsoft's FIND/SEARCH troubleshooting page, because the FIND article linked from Microsoft's function index redirected to a retired page when checked on 2026-10-24.

| Excel | Status | Formula | Differences or reason |
|---|---|---|---|
| `SUM` | supported | `sum(s)`, `sum(a, b, …)` | Exact decimal, not double. |
| `AVERAGE` | supported | `mean(s)` | |
| `COUNT` | supported | `count(s)` | Members are typed: no "numbers only". |
| `COUNTA` | supported | `count(s)` | |
| `MIN` | supported | `min(s)` | An empty slice has no minimum, not 0. |
| `MAX` | supported | `max(s)` | As MIN. |
| `MEDIAN` | supported | `median(s)` | |
| `STDEV.S` | supported | `stdev(s)` | The fixed sequence of 15.9.2. |
| `STDEV.P` | supported | `stdev_p(s)` | |
| `IF` | supported | `if c then a else b`, `if(c, a, b)` | |
| `IFS` | partial | `if c1 then v1 else if c2 then v2 else …` | Needs a final `else`; Excel's `#N/A` has no equivalent. |
| `AND` | supported | `a and b`, `and(a, b, …)` | Booleans only. |
| `OR` | supported | `a or b`, `or(a, b, …)` | |
| `NOT` | supported | `not a` | |
| `ROUND` | supported | `round(x, digits)` | Half away from zero, as Excel. |
| `ROUNDUP` | supported | `round_up(x, digits)` | |
| `ROUNDDOWN` | supported | `round_down(x, digits)` | |
| `INT` | supported | `floor(x)` | |
| `FLOOR.MATH` | supported | `floor(x)` | One argument. |
| `CEILING.MATH` | supported | `ceiling(x)` | One argument. |
| `MOD` | supported | `mod(a, b)` | |
| `ABS` | supported | `abs(x)` | |
| `POWER` | supported | `x ^ y` | Non-integer exponents by POW-EXPLN. |
| `SQRT` | supported | `sqrt(x)` | SQRT-T40. |
| `EXP` | supported | `exp(x)` | 34 digits, not 15. |
| `LN` | supported | `ln(x)` | |
| `LOG` | partial | `ln(x) / ln(base)` | Two roundings: compare after `round`. |
| `LOG10` | partial | `ln(x) / ln(10)` | As LOG. |
| `SIN` | supported | `sin(x)` | Radians, or `deg`. |
| `COS` | supported | `cos(x)` | |
| `TAN` | partial | `sin(x) / cos(x)` | |
| `ATAN2` | supported | `atan2(y, x)` | **Excel's argument order is ATAN2(x, y).** |
| `ASIN` | partial | `atan2(x, sqrt(1 - x ^ 2))` | |
| `ACOS` | partial | `atan2(sqrt(1 - x ^ 2), x)` | |
| `ATAN` | partial | `atan2(x, 1)` | |
| `PI` | supported | `pi()` | 34 digits. |
| `DEGREES` | partial | `convert(x, "deg")` | Radians are dimensionless. |
| `RADIANS` | partial | `convert(x deg, "1")` | |
| `SUMPRODUCT` | supported | `sum(a(*) * b(*))` | Joined on keys, not positions. |
| `SUMIF` | partial | `sum(f(row: *, item: "bolt", region: *))`, or `sum(filter(s, x -> x > 5))` | Criteria become keys or predicates; wildcard criteria are not supported. |
| `SUMIFS` | partial | `sum(f(row: *, item: "nut", region: "north"))` | As SUMIF. |
| `AVERAGEIF` | partial | `mean(…)` | As SUMIF. |
| `AVERAGEIFS` | partial | `mean(…)` | As SUMIF. |
| `COUNTIF` | partial | `count(filter(s, v -> v > 25))` | As SUMIF. |
| `COUNTIFS` | partial | `count(f(…: "nut", …: "north"))` | As SUMIF. |
| `VLOOKUP` | partial | exact: `at(s, k)`; approximate (TRUE): `last_before(s, k)` | By key, not column index: the looked-up function is the column. |
| `HLOOKUP` | partial | `at(s, k)` | As VLOOKUP. |
| `XLOOKUP` | partial | `at`; match mode -1 `last_before`, 1 `first_after`; `if_not_found`: `otherwise(at(s, k), d)` | Wildcard and binary-search modes not supported. |
| `INDEX` | partial | `at(s, k)` with `MATCH` | Positions have no meaning in a slice. |
| `MATCH` | partial | `at(s, k)` inside INDEX | MATCH alone (a position) is not supported. |
| `EDATE` | supported | `add_months(d, n)` | |
| `EOMONTH` | supported | `end_of_month(add_months(d, n))` | |
| `NETWORKDAYS` | supported | `business_days(a, b, calendar: …)` | Holidays are a calendar slice; a weekend parameter. |
| `WORKDAY` | supported | `add_days(d, n, calendar: …)` | As NETWORKDAYS. |
| `YEARFRAC` | partial | `year_fraction(a, b, "30/360_us" / "act/360" / "act/365f" / "30e/360")` for bases 0, 2, 3, 4 | Basis 1 (Excel's actual/actual) is not supported; `"act/act_isda"` is near it and differs. |
| `DATE` | supported | `date(y, m, d)` | No overflow of months or days: `E_FORMULA_DOMAIN`. |
| `YEAR` | supported | `year(d)` | |
| `MONTH` | supported | `month(d)` | |
| `DAY` | supported | `day(d)` | |
| `WEEKDAY` | supported | `mod(weekday(d), 7) + 1` | `weekday` is ISO (Monday 1). |
| `LEN` | supported | `len(s)` | Code points, not UTF-16 units. |
| `LEFT` | supported | `substr(s, 1, n)` | |
| `RIGHT` | supported | `substr(s, len(s) - n + 1, n)` | |
| `MID` | supported | `substr(s, i, n)` | |
| `CONCAT` | supported | `concat(a, b, …)` | The result is NFC. |
| `CONCATENATE` | supported | `a & b & …` | |
| `FIND` | supported | `find(needle, s, [start])` | 0 when not found, not `#VALUE!`. |
| `SEARCH` | partial | `find(lower(needle), lower(s))` | No wildcards. |
| `UPPER` | supported | `upper(s)` | Unicode case mapping. |
| `LOWER` | supported | `lower(s)` | |
| `TRIM` | supported | `trim(s)` | |
| `SUBSTITUTE` | partial | `remove_chars(s, c)` | Only `SUBSTITUTE(s, c, "")` with `c` one character (or several, each removed wherever it occurs, which Excel does not do); general replacement is not in this revision. |
| `FIXED` | supported | `fixed(x, n)` | With `no_commas` TRUE. |
| `IFERROR` | partial | `otherwise(x, y)` for slice absence; arithmetic: `if b = 0 then y else a / b` | Arithmetic faults are not catchable (15.12). |
| `IFNA` | partial | `otherwise(x, y)` | |
| `TEXT` | not supported | `text(x)`, `fixed(x, n)` | Format strings are locale-dependent. |
| `VALUE` | not supported | none | Locale-dependent parsing. |
| `NOW` | not supported | `asof()` or a valid-time argument | Purity: no clock. |
| `TODAY` | not supported | `date_of(asof())` or a valid-time argument | Purity: no clock. |
| `RAND` | not supported | none: publish random values as stored cells | Purity: no randomness. |
| `RANDBETWEEN` | not supported | none | As RAND. |
| `INDIRECT` | not supported | none | Inputs must be static. |
| `OFFSET` | not supported | a bounded slice with a static shape | Dynamic ranges cannot be derived statically. |

What Excel users will miss first: `IFERROR` over arithmetic, `TEXT` format strings, wildcard criteria, positions (`INDEX` by row number, `MATCH`, `OFFSET`), `NOW()`, and that results have 34 digits where Excel shows 15.

### 15.15 Reserved for classes (1.3b)

Since `spec-0.5.0` these forms have the meaning section 16 gives them (16.3); every body valid under `spec-0.4` keeps its meaning, since each form was an error there. Outside the positions 16.3 gives them they stay `E_FORMULA_RESERVED`: a key literal or period that is not an argument of a string parameter, `this` or `super` outside a method body, and `.` after an expression that is not an object. The text below is the reservation as `spec-0.4.0` wrote it.

Three forms are reserved so that 1.3b can add meaning without changing any 0.4.0 body:

1. **Method chaining.** `postfix = primary *( "." name "(" [ args ] ")" )`: `rates.example.org/fx_pair(base: "EUR", quote: "USD").forward(tenor: "1M")`. `).` is `E_FORMULA_RESERVED` now. A method call will resolve to a read of the method's function with the object's keys as its first arguments (by `signature.order`), so its canonical AST, and hash, equal those of the plain read.
2. **Key literals.** A word with a capital letter not followed by `(` (`EUR`) and digits followed by `D`, `M` or `Y` (`1M`, `10Y`) are reserved for class keys; in 1.3b they are strings checked by the class's key normalisation and printed quoted, so `fx_pair(EUR, USD)` and `fx_pair("EUR", "USD")` will have one AST. `1W` stays one watt; a one-week tenor is `7D`.
3. **Class-typed keys.** When a callee's parameter is declared with a class type (1.3b), a call in that position will be the object's key, not a read and not an input. The distinction is made at resolution from the callee's signature, with an AST node kind `key`; 0.4.0 signatures cannot declare class types, so every 0.4.0 body keeps meaning a read.

## 16. Classes

Since `spec-0.5.0` (step 1.3b). A **class** names a kind of thing by its key tuple and gathers the functions about it as **methods**. An **object** is a class and one key tuple: it is never stored and is never a value of its own (provisional, the class layer: a body may write its key as a value, 16.3). A method is an ordinary function (section 7) whose first arguments are the class keys in class order, so reading a method of an object is reading a cell of that function: receipts, verification (section 10) and every hash defined before stay as they are. Classes add a third hashed object, the class descriptor, and resolution sugar over reads.

### 16.1 The class descriptor

A class descriptor is a JSON object with the members below. `keys`, `methods`, `order` and `steward` are required; the others are optional, and an optional member is absent rather than empty (`E_SCHEMA` for an empty array, an empty `extent`, or `final` other than `true`). Any other member is `E_SCHEMA`.

```json
{
  "keys": {"base": {"key_normalisation": "upper_ascii", "type": "string"},
           "quote": {"key_normalisation": "upper_ascii", "type": "string"}},
  "methods": {"cross": "<fn_hash>", "forward": "<fn_hash>", "rate": "<fn_hash>"},
  "order": ["base", "quote"],
  "steward": {"namespace": "rates.example.org", "process": "https://rates.example.org/classes/change"}
}
```

- `keys`: the key arguments, from name to declaration. A name is an argument name (2.4, `E_CANON_ARG_NAME`); at most 32 keys (`E_CANON_LIMIT`). A declaration is `{"type", ...}` for a scalar key or `{"class": <full class name>}` for a **class-typed key**, whose value is the key of an object of that class, encoded as one string (16.5). A scalar key's type is one of the types of section 3 but `blob` (`E_CANON_TYPE`); a `number` key has a `unit` as in 7.1 and no other key does (`E_CANON_UNIT`); a `string` key has `key_normalisation`, one of the rules of 16.4 (`none` included), and no other key does (`E_CLASS_MEMBER`, also for an unknown rule; on a function's argument an unknown rule is `E_SCHEMA`, 7).
- `order`: every key name exactly once, the order of the key tuple and of a method's first arguments (`E_CANON_SET`).
- `methods`: from method name (2.2, `E_CANON_NAME`) to function hash (64 lowercase hex digits, `E_CANON_HEX`).
- `parent` (optional): the class hash of the parent class (16.2). It stays a hash: the name a `super` read prints is the one bound to that hash when the method is defined (16.3).
- `final` (optional, `true`): a subclass may add methods but override only those listed in `open`.
- `open` (optional): method names of this class, ascending and unique (`E_CANON_SET`), overridable in a subclass of a final class; only with `final` (`E_CLASS_MEMBER`).
- `steward`: `namespace`, the namespace that keeps the class (2.3), and `process`, an https URL of its change process (by the licence URL rule of 8.1; `E_CLASS_MEMBER`).
- `maps` (optional): ontology URIs the class corresponds to, ascending and unique: a scheme and printable ASCII, at most 512 characters (`E_CLASS_MEMBER`).
- `inverse` (optional): attribute names, ascending and unique, each with a method `by_<attribute>` in `methods` that returns a key of this class (16.2): the inverse lookup from the attribute to the object (`E_CLASS_MEMBER`).
- `lookup` (optional, D93): the name of a method in `methods` (`E_CLASS_MEMBER`) mapping a **label** to a key of this class: its function takes exactly one argument, `label`, a `string` (`"valid": false`, no `classes`; it may carry a `key_normalisation`), with `"order": ["label"]`, and returns `{"type": "string", "classes": [<this class>]}` (`E_CLASS_MEMBER`, 16.2 step 6). It is the class's "lookup method"; its recorded cells are the class's alias table. A label has no object yet, so the lookup method is exempt from taking the class keys first, and it is read by its plain name, `N/<lookup>(label)`, never as a method of an object (`E_FORMULA_METHOD`). Labels enter requests only (16.7).
- Since `spec-0.7.0` (K8, D116), amended by `spec-0.7.0` (D123): the lookup's `label` argument may carry the `key_normalisation` `label_fold` (16.4), and a label is **withdrawn** by a withdrawal (8.1, the null version) of its lookup cell. The lookup's return type `{"type": "string", "classes": [<this class>]}` does not allow `""`: an empty string there is `E_KEY_NORMALISATION`, as for any key (16.4). A request through a withdrawn label answers `not_covered` with `reason` and no receipt (16.7).
- `extent` (optional): `exists`, `keys` or both, each a function hash: functions taking exactly the class keys, in class order, and returning a boolean. `exists` says whether an object exists; `keys` is a stored function whose recorded cells are the class's objects, so the slice `keys(*, ...)` enumerates them (15.13). Provisional (the class layer): or, alone or beside `exists`, `objects_from`, a non-empty array of names of the class's methods, ascending and unique (`E_SCHEMA`, `E_CANON_NAME`, `E_CANON_SET`), each a stored function that takes exactly the class keys, in class order (`E_CLASS_MEMBER` otherwise, and for the lookup method). **The class's objects as of A are the keys of the cells of these methods that have a value as of A**, any value: a recorded `false` is a value, and a cell that is withdrawn has none. In a scenario they are the keys of the cells that have a value with the overrides in place (5.9): an object is added by giving one of these cells a value. With several methods an object is there while at least one of them has a value. `objects_from` and `keys` are not used together (`E_CLASS_MEMBER`). Like the rest of `extent`, `objects_from` is the class's own: a subclass that wants a list names it again, and may name an inherited method that takes all its keys. A listed method defined again has another function hash and none of the old cells, so its list is empty until they are recorded again; a mesh that defines a class whose listed method has no cells, where the method before it had some, says so in its answer, naming both, and does not refuse it.
- `implements` (optional): class hashes of interfaces (keyless classes, 16.2) this class implements, ascending and unique.
- `checked_by` (optional; provisional, 16.10): an object, not empty, from the name of a method to the names of its **checks**, a non-empty array of method names, ascending and unique (`E_SCHEMA`, `E_CANON_NAME`, `E_CANON_SET`). Every name, of a method and of a check, is a method of the flattened class and does not begin with `super_` (`E_CLASS_MEMBER`). `{"movement": ["bank_agrees"]}` says that the method `bank_agrees` checks `movement`.

**Check order.** The structure over the whole descriptor first (`E_SCHEMA`), then the members in this order: `keys` (the count, then each key in JCS order of names: its name, then its declaration), `order`, `methods` (in JCS order of names), `steward`, `parent`, `open`, `maps`, `inverse`, `lookup`, `extent`, `implements`, `checked_by` (in JCS order of names).

The **class hash** is SHA-256 of the canonical bytes (6.2) of the flattened descriptor (16.2). As for functions, the class name is not part of it. A **class name** is a full name as a function name is (2.3), `rates.example.org/fx_pair` (since `spec-0.6.1` its namespace may have DNS segments, `rates.example.org/relay/ecb.europa.eu/fx_pair`; its last segment is a name), and binds to a class hash through the bindings resource (9.7), whose answer gives it as `class_hash` in place of `fn_hash`, and may be pinned as a function is: `rates.example.org/fx_pair@<class hash>(...)` in a request (5.8).

### 16.2 Define and flattening

A class is defined from the descriptor its author writes, which holds the class's own keys and methods and, for a subclass, `parent`. Define checks it, flattens it onto its parent, and checks the result; **the flattened descriptor is the class descriptor, and its hash is the class hash**. A child's flattened descriptor names its parent's hash, so a parent defined anew does not change a child's hash until the child is defined again against it. Define checks, in this order, reporting the first failure:

1. The class name (2.3, `E_CANON_NAME`). It is under the namespace of the definer: a namespace defines classes under itself only (`E_CLASS_OWNER`).
2. The descriptor as written (16.1).
3. **The parent**, when there is one: its class descriptor is known (`E_CLASS_PARENT`). No key of the parent is declared again (`E_CLASS_INHERIT`): keys are inherited, never removed or retyped. Flattening gives the keys of the parent and then the class's own; `order` the parent's order followed by the class's own; `methods` the parent's (provisional: without its `super_` methods, 16.3), overlaid by the class's own; `implements` the union of the parent's and the class's own; (provisional) `checked_by`, for each method that either names, the union of the two lists, in ascending order. The other members are the class's own, and `parent` stays. Single inheritance only.
4. **Overrides**: a method of the class with the name of a parent method and another hash. When the parent is `final`, a method not listed in the parent's `open` is not overridden (`E_CLASS_FINAL`): a subclass of a final class adds methods. An override keeps the overridden method's signature, so its arguments, return type and unit (`E_CLASS_OVERRIDE`).
5. The flattened descriptor (16.1).
6. **Methods**, in JCS order of names: each hash has a descriptor (`E_CLASS_METHOD`), with `order`, whose first arguments are the class keys in class order, each declaring its key (the same type, and unit for a number; for a string key exactly the key's `key_normalisation`, an absent member meaning `none`, since `spec-0.5.0`, D92; for a class-typed key a `string` argument with `"classes": [<that class>]`) (`E_CLASS_METHOD`). The method `lookup` names instead takes exactly one `string` argument `label` and returns a key of this class, as 16.1 says (`E_CLASS_MEMBER`), and is exempt from the keys. A method that a parent declared, overridden or not, takes the keys the parent had, a prefix of the class order. `same_as` (a reserved name) returns a key of another class: `{"type": "string", "classes": [...]}` not naming this class; a `by_<attribute>` method of `inverse` returns a key of this class (`E_CLASS_METHOD`).
7. `extent` functions as in 16.1 (`E_CLASS_MEMBER`), then (provisional) `checked_by`, in JCS order of names: its names as in 16.1 and its checks as in 16.10 (`E_CLASS_MEMBER`).
8. **Interfaces.** An interface is a keyless class: a method set. Each class in `implements` is a keyless class the define knows, and the class has each of its methods with that method's signature once the class keys are taken away: the same remaining arguments, order and return (`E_CLASS_INTERFACE`). Define receives the interface methods' function descriptors, as it receives the class's methods' (step 6), and the interfaces' flattened class descriptors, as it receives a parent's (step 3); in a `class` vector both come in its `env` (`functions`, `classes`).

A namespace that does not own a class does not change it: it subclasses it (step 3), or writes functions of its own whose first arguments are the class keys and calls them as extension methods (16.3). Override checks therefore concern subclasses only.

### 16.3 Method calls

The method `m` of the class named `N` is the function named `N/m`: binding `N` binds `N/m`, to the method's function hash, for each method that `N` adds or overrides (its own methods); an inherited method is not bound under `N` (see **Inherited methods** below, K5). A method call is sugar for a read of that function, with the object's keys as its first arguments: **`N(k1, k2).m(a)` denotes the same cell, with the same cell id, as the plain read `N/m(k1: ..., k2: ..., a: ...)`**, and resolves to the same canonical AST (15.5), so it prints the same body and derives the same inputs. In a body, `scripture.example.org/verse("quran", "2", 1, 255).text("uthmani")` is the cell of `scripture.example.org/verse/text(corpus: "quran", book: "2", chapter: 1, verse: 255, edition: "uthmani")`: the verse class has four keys (corpus, book, chapter, verse), and the edition is the method's argument. In a request, whose arguments are read by the types of their positions (5.8), the same call is `scripture.example.org/verse(quran, 2, 1, 255).text(uthmani)` (`call/class-unquoted`). The `formula/class-*` vectors give each form with its plain read.

```
postfix       = primary *( "." ( name / qualified-name ) "(" [ read-arg *( "," read-arg ) ] ")" )
primary       =/ "this" / "super"                     ; a method's receiver; provisional: this also as a value
key-literal   = <a word with an uppercase letter, not a keyword, not followed by "("> / 1*DIGIT ( "D" / "M" / "Y" )
```

- **Objects.** A read whose name is bound to a class is an object: its arguments bind the keys, positionally by the class `order` or labelled, every key once (`E_FORMULA_ARG_MISSING`, `E_FORMULA_ARG_UNKNOWN`, `E_FORMULA_ARG_DUPLICATE`; no `*` or range, `E_FORMULA_PLACEMENT`). An object is the receiver of a method call or the value of a class-typed key or argument, and nothing else: as a value it is `E_FORMULA_METHOD` (provisional, the class layer: but where **An object as a value**, below, allows it).
- **Methods.** `.m(args)` on an object reads the cell of its function, `N/m` or, for an inherited `m`, `D/m` (below): the method must be in the class's flattened descriptor and that function bound to its hash (`E_FORMULA_METHOD`). The object's keys bind the function's first arguments: all the class keys for a method the class declared, the parent's keys for an inherited one (16.2). The call's own arguments then bind the remaining ones, positionally by `signature.order` after the keys, or labelled; a label naming a key is `E_FORMULA_ARG_DUPLICATE`.
- **Extension methods.** `.<qualified name>(args)` on an object reads that function, which must take the class keys first, in class order, with their types (`E_FORMULA_METHOD`). This is how a namespace that does not own a class adds a method to it, under its own namespace (16.2); it never overrides one, since a bare method name resolves through the class only. By longest match (15.2), `this.calc.example.net/f(x)` is the read of a function under the host `this.calc.example.net`, as before `spec-0.5.0`: an extension call on `this` is written as its plain read.
- **Key literals.** In a body, in an argument whose parameter or key is a `string`, a key literal is that string: `fx_pair(EUR, USD)` and `fx_pair("EUR", "USD")` have one AST, and a period `1M` is `"1M"`. For a parameter of another type a key literal is `E_FORMULA_TYPE`; anywhere else it stays `E_FORMULA_RESERVED` (15.15). A bare lowercase word in a body is always a variable (D37); a string key is quoted or passed as a variable. (Requests have no variables: there every argument is read by its position's type, 5.8.)
- **Keys are checked** against their normalisation (16.4), which since `spec-0.5.0` (D92) the method functions carry on their key arguments (7, 16.2), so the check is the same for the method call and its plain read: a string or key literal at define (`E_FORMULA_KEY`), and a key computed from an argument at evaluation, as the fault `E_FORMULA_KEY` (15.12). An extension method's own declarations govern its reads; it need not carry the class's rules, since the object's keys were checked against them.
- **Class-typed positions.** In a class-typed key, or an argument declaring `classes` (7), an object with literal keys is its key encoding (16.5), a string literal; an object of a class not declared there, or a string literal that is not the key of such an object, is `E_FORMULA_TYPE` (`E_FORMULA_KEY` when malformed). A string literal holding a key encoding is decoded against its class, exactly as an object literal is (16.5): a string inside it not canonical under its key's rule is `E_FORMULA_KEY` (`invalid/formula-class-quoted-key-not-canonical`), key names or types not the class's `E_FORMULA_TYPE`. An object there has literal keys: a bare lowercase word as an object literal's key is a variable (D37), so `iso.example.org/currency(eur)` in a class-typed position is an object with a non-literal key, `E_FORMULA_PLACEMENT`. Provisional (the class layer): that code stays for a class-typed key of a method call's receiver; as the value of a class-typed argument, or in an object that is itself a value, it is an object as a value (below).
- **`this` and `super`** are for the body of a method, defined with its class (a define-time environment naming the class, `method_of`); anywhere else they are `E_FORMULA_RESERVED`. `this.m(args)` is the read of `N/m` (`D/m` for an inherited `m`, below) with the method's own key arguments as keys. `super.m(args)` reads the parent's method `m` **by its function hash**: it compiles to a read of `P/m` (the defining class's name, `D/m`, when the parent inherits `m`, since the classes round) pinned to the hash in the parent's descriptor, so the AST's `read` node carries `fn_hash`, and the body prints it as `P/m@<fn_hash>(...)`. The name `P` is the class name that the class's `parent` hash is bound to in the definer's environment at define (the first in ascending order of name, should several be bound to it); `parent` stays a hash (16.1). If no name is bound to that hash there, the method's define fails with `E_CLASS_PARENT`; `super` in a method of a class without `parent` is `E_FORMULA_METHOD`. That pinned read is accepted in the body of a method (and by an evaluator reading a stored body), and stays `E_FORMULA_PLACEMENT` in any other body. Evaluating it relies on no binding.
- **An object as a value** (provisional, the class layer). Where a string that names an object is expected, a body may write the object itself: `this`, or `N(k1, k2)` with any expressions as keys. Its value is the object's key encoding (16.5), made from the values of its keys, each checked against its rule as a read's key is (`E_FORMULA_KEY`). It may stand as an operand of `=` or `<>`, as the value of a class-typed argument or key (in a key of a method call's receiver only `this`, or an object with literal keys), as a branch of an `if`, as a `let` value, and as what the body returns when the return declares its class. Anywhere else it is refused as before: an object with `E_FORMULA_METHOD`, and a bare `this` with that code or, where `this` was reserved until now (an operand of arithmetic, a body that is `this` alone and returns no string, a body that does not parse), with `E_FORMULA_RESERVED`. So `filter(row/customer(company: company, row: *), c -> c = this)` finds the rows that point at this object, whatever characters its key holds. Where the other side is known to name objects of other classes only, the comparison is `E_FORMULA_JOIN`, since it could never be true. `this` as a value is an object of the class the formula is written in, also in a method rebuilt for a subclass. In the canonical AST it is the node `object` (`class`; `keys`, an object from key name to expression); it reads no cell and costs its nodes. The class is found by its name when the value is made, as a dispatch's is (16.6), to check the keys: a class that is not bound, or has other keys by then, is an error and never another value.
- **A method that reads itself** (provisional, the class layer). `this.m(args)` in the body of `m` is the plain read `N/m` with the method's own keys, as for any other method, and has the same body and hash as that read written out. It is accepted when at least one of the method's arguments is given another value than the method's own; `this.m` with every argument unchanged is the cell itself and can only go in a circle, so it is refused while the method is first defined with its class (`E_FORMULA_CYCLE`, as before). A cell that reaches itself at evaluation is `E_FORMULA_CYCLE`, as any is. In a method rebuilt for a subclass (below) the read of itself is replaced with the others.
- **Links in a row** (provisional, the class layer). In a body, as in a request, `this.to_b().to_c().word()` follows recorded links to any depth: the classes that a link's return declares are found through the definer's bindings as the walk reaches them.
- A method whose body reads another method of its own class reads it through `this` or an object. **One-way reads work** (D95): the read is by name, `N/m`, resolved through the binding of `N/m` as any read is, and not by hash, so a method defined after `m` reads `m` one way (in the vectors, fx_pair's `spot` reads `this.rate`, and `forward` reads both `this.spot` and `this.rate`: `formula-eval/class-spot`, `formula-eval/class-forward`). And **mutual reads** between two methods of one class are possible for the same reason (provisional, the class layer; excluded until then): the class descriptor holds each method's function hash, and a body holds the other's name, not its hash. A circle that changes no argument is refused (**Circles**, below).

**Inherited methods** (since `spec-0.7.0`, K5, **breaking**; D115). A method that `S` inherits without overriding, `m`, denotes the cell of `D/m`, where `D` is the class that defines it: the class that first gave `m` the function hash that `S`'s flattened descriptor holds for it. The walk to `D` is through the parent hashes, and each ancestor is found by its hash: `S`'s `parent` hash is held by the flattened descriptor of the class `P` (a class name bound to that hash, or, with no name bound to it, a descriptor held by hash only: in a vector, the env member `class_descriptors`). A method `S` writes itself, with a hash its parent does not carry, is `S`'s own, and reads `S/m`: an overridden method is `S`'s own. **An override needs no parent name**: deciding that it is one needs only `P`'s flattened descriptor, found by hash. If `P` carries `m` with the same hash, `m` is inherited: `D` is at or above `P`, the walk goes on from each ancestor's own `parent` while the carried hash stays the same, and `D` is the last class of that run. Only an inherited method needs a name: `D`'s hash must have a class name bound to it, the first in ascending order of name (as `super` names its parent), and that name is the one the read is of. The rule holds wherever a method is read: in a body (the AST's `read` names `D/m`), in a request (`resolved` says `method`, `to: D/m`), in a dispatch (16.6, each class's method is `D/m` for it), and through `this`. Binding `S` binds `S/m` for `S`'s own methods only (above), so the plain read `S/m` of an inherited method is `E_NAME_UNBOUND` in a request and `E_FORMULA_UNRESOLVED` in a body, and the object form (`S(...).m(...)`) is the way to reach it. If a hash the walk needs is held by no flattened descriptor, or `D`'s hash has no class name bound to it, that is `E_FORMULA_UNRESOLVED` in a body and `E_NAME_UNBOUND` in a request. **Computed methods follow the same rule**: a computed method's body was defined with the definer's `this` (its keys are the definer's), so its cell is `D/m`, and the memo and the receipts are shared between the classes that inherit it. The vectors `formula/class-inherited` (rewritten: its AST, body and inputs name `rates.example.org/fx_pair/cross`) and `formula/class-inherited-plain` (now `E_FORMULA_UNRESOLVED`) show the change; `formula/class-inherited-defining-plain` is the plain read of `D/m`, which the call form now equals.

**An override reaches the parent's formulas** (provisional, the class layer; it replaces the static rule of K6 and R12). When `S` overrides `b`, an inherited formula method `a` that reads `b` on the same object is `S`'s own: its body is the parent's, with the read of `P/b` replaced by `S/b`, and its cell is `S/a`. The replacement is made when `S` is defined and applies in turn to the methods that read `a`. A method with no such read stays inherited and keeps the parent's cell and hash. A read on the same object is one whose key arguments are the method's own key arguments, unchanged, in the key positions, however it was written (`this.b()`, the object written out, or the plain read): the canonical body holds one form for all of them. A read of another object's method is not replaced. The parent's cells do not change: `P/a` answers for an object of `P` as before.

- **What a rebuilt method is.** It is a method of `S` in every respect: `S`'s flattened descriptor holds its hash, binding `S` binds `S/a`, and its receipts name `S/a` and are signed and verified as any other. It keeps the parent's signature. A method that `S` writes itself is never rebuilt. The rebuilt body names the class that defines `b`, so that class needs a name bound to its hash, as for `super` (`E_CLASS_PARENT` otherwise): an override that no parent's formula reads needs none.
- **A final parent.** A rebuilt method counts as an override (16.2, step 4). When the parent is `final` and `open` lists `b` but not `a`, define fails with `E_CLASS_FINAL`, naming `a` and the method it reads: the author of the parent opens both or neither.
- **`super`.** `super.a()` in a method of `S` reads the parent's `a` as `S` sees it. When the parent's `a` is stored, or reads nothing that `S` overrides, that is the parent's cell, by its hash, as before. Otherwise it is the cell `S/super_a`, a method of `S` whose body is the parent's with the same replacements. So with `b` recorded as 10 in `P` and 1010 in `S`, `a` as `this.b() * 2` in `P` and `super.a() + 1` in `S`, `S/a` is 2021 and `P/a` is 20. A method of `S` given by its hash is as it was defined: when it reads `super.a` by the parent's hash, and `S` overrides what that `a` reads, define refuses it (`E_CLASS_METHOD`); give it as a formula.
- **A method that reads itself.** A read that the parent's `a` makes of itself is a read of `a` by its name, as any other: in `S/super_a`, and in a rebuilt `S/a`, it is of `S/a`. So `super.a()` runs the parent's text, and where that text says `a` it means the object's own `a`, as in C++. What `S` adds is added at every step. An example: `balance` of `P` (key `account`, argument `day`) is `if day <= 2026-01-01 then this.moves(day) else this.balance(day - 1 d) + this.moves(day)`, with `moves` recorded as 100, 50, -20, 30 and 40 on the first five days of January. `S` writes `balance` as `super.balance(day) + 10`.

  | | 1 Jan | 2 Jan | 3 Jan | 4 Jan | 5 Jan |
  |---|---|---|---|---|---|
  | `P/balance` | 100 | 150 | 130 | 160 | 200 |
  | `S/super_balance` | 100 | 160 | 150 | 190 | 240 |
  | `S/balance` | 110 | 170 | 160 | 200 | 250 |

  `S/balance` on 3 January reads `S/super_balance` on 3 January, which reads `S/balance` on 2 January: a circle of methods, and none of cells.
- **An override that applies from a day.** An override written as a formula may say the day it applies from (`applies_from`, beside its formula and signature in the class its author writes); with none, it applies from the beginning of time. The day is a day of the books: it is compared with the one argument of the method that is marked `view` (7) and is a `date`, a `month` or a `year`, and is a value of its type; a method without exactly one such argument is refused (`E_CLASS_METHOD`). Define writes it into the body, which is `if <the argument> < <the day> then super.a(...) else <the override>`, with every argument passed on. The day is written as a date (`2026-01-03`), for a month as `month_of(2026-01-01)` and for a year as `year_of(2026-01-01)`, each of its first day. So `S/a` alone holds the comparison, on the day that it is read at: a method that reads `a` for an earlier day gets the parent's figure, whatever its own day; and a subclass of `S` with a day of its own has both. The body is an ordinary one: it is hashed, evaluated and checked as any other, a receipt for an earlier day cites only what the parent's figure rests on, and nothing outside the body holds the day. With `balance` above applying from 3 January, `S/balance` is 100, 150, 140, 180 and 230. A recorded or a Python override, or one given by its hash, has no text to write it into, and applies from no day.
- **Reserved names.** A method name beginning with `super_` is reserved for these methods (`E_CLASS_MEMBER` in a class as its author writes it). A subclass of `S` does not inherit them: flattening leaves the parent's out, and each class makes its own. Over three levels, where `S`'s `a` and `T`'s `a` both call `super.a()` and `T` overrides something that `P`'s `a` reads, `T` has `super_a`, the body of `S/a` as `T` sees it, and `super_super_a`, the body of `P/a` as `T` sees it.
- **Circles.** Two methods of a class may read each other, as one may read itself (above), when an argument changes on the way. A circle in which every read gives every argument of the method it reads the reader's own argument of the same name, unchanged, comes back to the cell it began at: define refuses it (`E_CLASS_METHOD`), naming the methods, when at least one of them is a formula that this define makes; one of methods all given by their hashes is found when it is evaluated. An argument counts as unchanged when it is written as its own name alone, also where a `let` has given that name another value. Any other circle is accepted, and whether it ends is a matter of the values: a cell that reaches itself is `E_FORMULA_CYCLE` when it is evaluated, and arguments that move away for ever run out of fuel.
- **What is not a formula.** A stored method and a Python method have no body to rebuild. A Python method that reads `P/b` keeps reading it.
- **When.** Everything is decided when `S` is defined. A parent defined anew reaches `S` only when `S` is defined again against it. A class defined before this rule keeps its hashes and its cells until it is defined again.


Receipts, verification and every hash stay as they are: the cell of a method call is an ordinary cell of the method's function, signed and verified as any other.

### 16.4 Key normalisation

A string key's `key_normalisation` names the rule its values are canonical under. A value that is not canonical is rejected with `E_KEY_NORMALISATION`, never repaired: in a call (5.8), in a key literal of a body (16.3, there `E_FORMULA_KEY`), and in an object key (16.5). Since `spec-0.5.0` (D92) the rule is also carried on the method functions, as the `key_normalisation` of their key arguments (7), so every read of a method's function, plain or method, is checked by the same rule; at evaluation, a computed value that is not canonical is the fault `E_FORMULA_KEY`.

A key value is first a string value (3.5), whatever its rule: every code point assigned in Unicode 15.1, no control character (so no tab, line feed or NUL), in NFC, at most 1024 bytes, each failure with 3.5's code (`E_CANON_STRING`, `E_CANON_LIMIT`) and never `E_KEY_NORMALISATION`. Its rule is checked then; every rule but `none` also rejects the empty string. A rule name not in the list is `E_CLASS_MEMBER` in a class key (16.1) and `E_SCHEMA` on a function's argument (7). The closed list:

| Rule | Canonical when the value |
|---|---|
| `none` | is any string valid by 3.5, the empty string included |
| `upper_ascii` | holds printable ASCII only, U+0021 to U+007E, and no lowercase letter `a`-`z`: `EUR`, `1M`, `XAMS:ASML` |
| `nfc_strict` | holds no format character (General_Category Cf) and no White_Space character (the Unicode 15.1 property) other than U+0020: none of U+00A0, U+1680, U+2002-U+200A, U+2028, U+2029, U+202F, U+205F and U+3000 (the other White_Space characters are refused by 3.5: U+0009-U+000D and U+0085 are controls, and U+2000 and U+2001 are not NFC); and no leading, trailing or repeated U+0020 |
| `arabic_skeleton` | holds no Arabic mark: U+0610-U+061A, U+064B-U+065F, U+0670, U+06D6-U+06DC, U+06DF-U+06E8, U+06EA-U+06ED, and no tatweel U+0640: `بسم ٱلله` |
| `hebrew_consonantal` | holds no Hebrew point or accent, U+0591-U+05C7, except maqaf U+05BE, paseq U+05C0, sof pasuq U+05C3 and nun hafukha U+05C6 (the set of `remove_chars` in `formula-eval/hebrew-consonantal`): `בראשית` |
| `greek_unaccented` | has no combining mark U+0300-U+036F in its NFD form (accents, breathings, iota subscript): `λογος`, not `λόγος` |
| `label_fold` (since `spec-0.7.0`; K8) | is its own folding: Unicode default case folding, then NFC, each run of White_Space (the Unicode 15.1 property) one U+0020, and no leading or trailing U+0020; `Apple`, `green  apple` and `straße` are not canonical, `apple` and `green apple` are |

The list grows only through revisions of this specification. The `normalisation` vectors give canonical and non-canonical values of each rule.

**`label_fold`** (since `spec-0.7.0`, K8, D116) is the rule of a **label**: the `label` argument of a lookup (16.1), which a function's `string` argument may declare, and never a class key (16.1). A value is canonical when it equals its own folding, which is computed in this order: Unicode default case folding (full), then NFC, then each run of White_Space characters (the Unicode 15.1 property, U+0009 to U+000D and U+0085 excluded, as 3.5 refuses them first) becomes one U+0020, and leading and trailing U+0020 are removed. The empty string is refused, as under every rule but `none`, and a value that is not a string valid by 3.5 is refused with 3.5's code first. A request's label is **folded by the mesh**, not refused (16.7); a stored label that is not its folding is `E_KEY_NORMALISATION` at publish; a key is never folded.

### 16.5 Object keys

An **object** is the JSON object `{"class": <class name>, "class_hash": <class hash>, "keys": {<key name>: <typed scalar>, ...}}`, every key bound; its **object id** is SHA-256 of its canonical bytes. An object is never stored and has no receipt.

The object JSON holds typed scalars only: a **class-typed key** is the typed scalar `{"type": "string", "value": <its key encoding>}` (the encoding below), never a nested object, and in the object's call form (16.8) it is that encoding as a quoted string. So the object of `rates.example.org/ccy_pair(base:iso.example.org/currency(code:"EUR"),quote:iso.example.org/currency(code:"USD"))`, whose class hash in the vectors' world is `7dec090c2573450e6e9ee022f0d3c128529afa551c7f9bf47e949f0bfb2937c4`, is

```json
{"class": "rates.example.org/ccy_pair", "class_hash": "7dec090c2573450e6e9ee022f0d3c128529afa551c7f9bf47e949f0bfb2937c4",
 "keys": {"base": {"type": "string", "value": "iso.example.org/currency(code:\"EUR\")"},
          "quote": {"type": "string", "value": "iso.example.org/currency(code:\"USD\")"}}}
```

and its object id is `fcb2180650816aab6614bc0fd855fdec3301e41eab5a6bbcea0970f3cb7a590a` (`key/nested-object`); its call form is `rates.example.org/ccy_pair(base: "iso.example.org/currency(code:""EUR"")", quote: "iso.example.org/currency(code:""USD"")")`.

When a key is class-typed, or a method returns an object, the object travels as **one canonical string**, its key encoding:

```
key-encoding = class-name "(" [ key-pair *( "," key-pair ) ] ")"
key-pair     = name ":" key-value                 ; names strictly ascending
key-value    = DQUOTE *( string-char / 2DQUOTE ) DQUOTE / number / date / instant / "true" / "false" / key-encoding
```

`iso.example.org/currency(code:"EUR")`; nested: `rates.example.org/fx_pair(base:iso.example.org/currency(code:"EUR"),quote:iso.example.org/currency(code:"USD"))`. The class name is in full; the keys are labelled, in ascending order of name, with no space; a string is quoted with `"` doubled inside and follows 3.5; numbers, dates and instants are in their lexical forms; a class-typed key is its own encoding, unquoted. The encoding of an object is unique, so it is a string value with one spelling: anything that is not exactly the encoding of what it decodes to is `E_KEY_ENCODING`.

**Limits and codes.** An encoding is one string value (3.5): as a whole it holds no control character, is NFC and is at most 1024 bytes, which also bounds every string value inside it; and each string value inside it follows 3.5. Every failure to decode is `E_KEY_ENCODING`: the syntax above, a key named twice or out of order, text after the closing parenthesis, a whole encoding over 1024 bytes, a string value inside it breaking 3.5 (a control character, an unassigned code point, a string that is not NFC), and a number, date or instant not in its lexical form (3.1-3.3: a date that is not a calendar day, an instant that is not a real time). Where an encoding is first read as a string value, a call's argument (5.8) or a typed scalar's value, that string's own checks come first, with 3.5's codes (`E_CANON_STRING`, `E_CANON_LIMIT`). An encoding whose class is known is decoded against it as well (16.3, 16.6, 16.8): its key names are exactly the class's, each value has its key's type (a class-typed key decoded against its own class, when that is known), and each string value is canonical under its key's `key_normalisation` (16.4). In a class-typed position of a body or a request (16.3, 5.8), a quoted encoding is checked so, exactly as an object literal is: a string value not canonical is `E_FORMULA_KEY` in a body and `E_KEY_NORMALISATION` in a call; key names or types not the class's are `E_FORMULA_TYPE` in a body and `E_CANON_TYPE` in a call, as for a key of a class not declared there. At evaluation, a dispatched value is decoded against its class for its key names and types; its normalisation is the method's argument rule (16.6).

### 16.6 Bounded dispatch

A `string` argument declaring `classes` (7) holds the key of an object of one of those classes. A method call on such an argument, or on any expression whose value is declared to be an object key (a read whose function returns `{"type": "string", "classes": [...]}`), dispatches: **the function declares statically the set of classes it may call the method on**, and calls the method of the class the key names.

- At define, every class of the set is known, has the method, has the function its method reads (`<class>/m`, or `D/m` for an inherited method, 16.3) bound to its hash, and has it with one signature once its keys are taken away (`E_FORMULA_METHOD`, `E_FORMULA_DISPATCH`). The AST node is `{"node": "dispatch", "on": <expr>, "method": m, "classes": [...], "args": {...}}`, printed `<on>.m(...)`; the derived `inputs` hold, for every class of the set, the cell its method reads (`<class>/m`, or `D/m` for an inherited method, 16.3, since the classes round).
- At evaluation, the key is decoded (16.5): a value that is not the key of an object of a class in the set (a class outside the set, a malformed encoding, or keys that are not the class's key names and types) is a **formula fault**, `E_FORMULA_DISPATCH_KEY`: the cell has no value, `not_covered` with `fault` (15.12, D94). A well-formed key of a class of the set whose string values are not canonical under the class's rules is still a key of that class (it decodes against the class): the read proceeds, and the method's argument rule gives the fault `E_FORMULA_KEY` (16.4; `calc.example.net/bond(isin:"xs0001")`). Then its class's method `m` is the function bound to `<class>/m` as of the read: `<class>/m`, or the class, not bound then is `E_FORMULA_UNRESOLVED` (15.8's general rule, 15.12); `<class>/m` bound to another hash than the class's method `m` is `E_FORMULA_DISPATCH`, not the define-time `E_FORMULA_METHOD` that 15.8 would give (a binding changed since define; `invalid/formula-eval-class-dispatch-rebound`). Both are the mesh's failures, never faults. The read is of that function, with the key's values as its keys: **lineage records the receipt, and so the function hash, actually called** (`formula-eval/class-dispatch-bond`, `formula-eval/class-dispatch-swap`).
- Verification is unchanged (10.1): an input receipt's function name is one of the descriptor's `inputs` (`E_INPUT_UNDECLARED`), which lists every method the dispatch could call. That the hash called was the class's method is checked by the evaluator and by recomputation, which evaluates the dispatch again.
- A chain on a returned key, `verse(...).next().text("uxlc")`, is a dispatch over the returned classes. Since the classes round (`spec-0.7.0`, K10) a request may chain it (5.8): each link is such a dispatch, read as of the call's asof, and a key outside the declared classes is the fault `E_FORMULA_DISPATCH_KEY` (15.12).
- **What a dispatch relies on** (8.2). The class is relied on through its methods' bindings, which are bound in the same transaction as the class (16.3, 9.7): a dispatch reads the binding of `<class>/m`, whose start is among the receipt's `asof` candidates (8.2 rule 2, 15.12), and no separate class binding is read. A dispatching receipt's `asof` candidates are therefore those of the `<class>/m` bindings read.

### 16.7 Defaults and short calls

- **Defaults.** An unbound argument whose declaration has `"default": "asof"` (7) binds to the evaluation asof: the canonical AST holds `asof()` for an instant, `date_of(asof())` for a date, so `rates.example.org/fx_rate(EUR, GBP)` and `rates.example.org/fx_rate(base: "EUR", quote: "GBP", date: date_of(asof()))` are one body, and asof-dependent (15.12). In a call (5.8), the default takes the call's `asof`, or the mesh's now when the call has none, and the cell URI carries the value. A mesh always answers with its own now. A call evaluated with no now, with no `asof` and no clock (a `call` vector whose `env` has no `now`), that needs one, for an `asof` default or a label's lookup, is `E_ARG_MISSING` (`invalid/call-class-default-no-now`, `invalid/call-class-lookup-no-now`).
- **Short calls.** In a request only, a bare name in the function position resolves through the mesh's alias map, and `@alias` as before; a bare word in an argument position is a value (5.8). Bodies keep `@alias` (D37), so no body changes meaning.
- **Labels** (since `spec-0.5.0`, D93). In a request only, `N[label]` names the object of class `N` that the class's `lookup` method (16.1) maps the label to: `rates.example.org/fx_pair[cable].rate(2026-03-16)`. The label is one request value (5.8), a quoted string or an unquoted token, read as the lookup's `label` argument (with its `key_normalisation`, if any); `N[label]` stands where `N(keys)` would, as the receiver of a method call (`E_PARSE_URI` otherwise). The mesh reads the cell `N/<lookup>(label: ...)` as of the call's `asof` (its now, when the call has none); its value is the key, and the call is then the method call on that object. A class without `lookup`, or a label whose lookup cell has no value as of that instant, is `E_NAME_UNBOUND` (it may be bound later, as an alias may). In a body `N[...]` stays `E_FORMULA_SYNTAX`: a label is resolved by data, so it would make a body's meaning depend on the lookup's cells.
- **Folded labels and withdrawal** (since `spec-0.7.0`, K8, D116; amended by `spec-0.7.0`, D123). A label is folded (16.4, `label_fold`) before its lookup is read: a request's label is folded by the mesh, the one repair a request makes, for this rule only, and the lookup's stored labels are folded labels. Keys stay strict: a key that is not canonical is `E_KEY_NORMALISATION`, never repaired. A withdrawn label, whose lookup cell is withdrawn (16.1), answers `not_covered` with `reason`, the withdrawal's text, and no receipt, since no cell of the request was resolved (5.5, the label case); an unknown label is `E_NAME_UNBOUND`.
- **What was resolved.** The answer to a short call says what it resolved, in the envelope, not the receipt: the member `resolved` (5.5), `{"call": <the full canonical call>, "resolutions": [{"from", "kind", "to"}, ...], "aliases_tx"?: <the instant of the alias snapshot used>}`. The full canonical call is the full name and every argument labelled, in ascending order of name, as `name: <literal>`, then `?asof=` when the call had one; a resolution's `kind` is `alias`, `method`, `default` or `lookup`; a `lookup` resolution is `{"asof", "from", "kind", "to"}`: the label, the key encoding it resolved to and the snapshot instant of the lookup read (`call/class-lookup`). An older alias snapshot gives the resolution it gave then (`call/class-short`, `call/class-short-old-snapshot`).
- **The details of `resolved`.** The resolutions are in the order alias, lookup, method, default: the function position's alias, the label's lookup, the method, then each default in ascending order of argument name. An `alias` resolution's `from` is the name as written, `@name` for an `@alias` and `name` for a bare name, and its `to` the full name. **Every alias is a resolution**: every `@name` and every bare name, with or without an alias snapshot, a pinned one included (`@fx@<hash>(...)`, whose `resolved.call` is the pinned full call, `name@<hash>(...)`). A `method` resolution's `from` is `<class full name>(...).<method as written>`, the qualified name for an extension method (`rates.example.org/fx_pair(...).calc.example.net/fx_extra/carry`), and its `to` the function read; a `default`'s `from` is the argument name and its `to` the value. `aliases_tx` is present exactly when an alias was resolved and the snapshot is known. `resolved` is absent when nothing was resolved (a plain or pinned call of a full name). A `call` vector's `resolved` is compared only when the vector carries it (11).
- **Chains and literal defaults in `resolved`** (since `spec-0.7.0`, K10, K13, D118, D120). A chain (5.8) adds one resolution per link: `{"asof", "from", "kind": "chain", "to"}`, `from` the method as written (its name, without arguments), `to` the key encoding its cell held, `asof` the instant the cell was read as of. The chain entries come after the lookup and before the method; a link's default, a literal (7), is a `default` resolution whose `to` is its lexical value; the defaults come last, those of the links first, then those of the last method, each group in ascending order of argument name. The kind `chain` is a resolution's kind as `lookup` is, with `asof`.

### 16.8 describe and short ids

A mesh MAY serve `describe` (its mesh document's `describe` endpoint, 9.6). The answer is a JSON object, the mesh's statement (`schemas/describe-class.schema.json`, `schemas/describe-object.schema.json`); a client checks it (the describe check, below) and reports a failure as `E_DESCRIBE`, or a parse code.

- **For a class**: exactly `kind` (`"class"`), `class` (its name), `class_hash`, `descriptor` (the flattened descriptor, which holds the steward and extent, and, provisional, `checked_by`), `methods`, the method table, and since `spec-0.6.1` optionally `publisher`, below: from each method name of the descriptor, and no other, to exactly `fn` (`<class>/<method>`, or for an inherited method the defining class's, `D/<method>`, 16.3, since the classes round), `fn_hash` (the descriptor's), `args` (the method function's arguments after the keys, with types and units), `returns` (its return, with its unit) and optionally `description`, a human sentence: a string of 1 to 1024 bytes valid by 3.5 (empty is `E_DESCRIBE`), and since `spec-0.6.0` optionally `tests` and `source`, below. `class_hash` is the descriptor's hash.
- **For an object**: exactly `kind` (`"object"`), `object` (16.5), `object_id`, `short_id`, `call` (the object's canonical call form: the class name and every key labelled in ascending order, `name: <literal>`), `methods` (the class's method names, ascending) and optionally `same_as`: object keys (16.5) the mesh links the object to, through its `same_as` methods, ascending and unique, at least one. `object_id` is the object's id, `short_id` its first 12 hex digits; with the class descriptor at hand, the keys and methods are the class's.
- **For a function** (since `spec-0.6.0`), for `{id}` a function name (2.3): exactly `kind` (`"function"`), `fn` (the function's name), `fn_hash` (64 lowercase hex digits), `args` (the function's arguments with their types and units, all of them, as a method entry gives its arguments after the keys) and `returns`; and optionally `description` (1 to 1024 bytes, valid by 3.5), `tests`, `source` and, since `spec-0.6.1`, `publisher`. Its shape is `schemas/describe-function.schema.json`.
- **`tests`** (since `spec-0.6.0`), in a method entry and in a function answer: exactly `branches`, `count`, `counterexamples` and `covered`, four integers by 5.5's integer rule (`1.0` and `1e0` are not), with `covered` at most `branches`. It is the mesh's statement of the tests it holds for that function hash (7.2).
- **Counterexamples in the named form** (since `spec-0.6.2`, D113, 7.3). `tests.counterexamples` counts the `false` `test_case` cells the mesh holds for a function: a two-argument cell counts by `function_hash` alone, as before; a three-argument cell counts for a function when both `function_hash` and `function` equal the function's, that is, its hash and its full name. For stored functions of one signature the two-argument form counts for each of them, which the named form avoids.
- **`publisher`** (since `spec-0.6.1`, D108), in a class answer and in a function answer, optional: the host of the namespace of `class` or `fn` (2.3), a DNS name (2.1). It says who publishes the function; **a domain inside a name is never the publisher**: for `rates.example.org/relay/ecb.europa.eu/fx_reference` the publisher is `rates.example.org`, and `ecb.europa.eu` appears only in the name and, for a relayed function, as `source.name`. The two are separate members, `publisher` and `source`, and a client shows them as two things. An object answer has no `publisher`; a method entry of a class answer has none either (the class's is the one). The member is **additive**: an answer without it is as valid as before, and a client of `spec-0.6.0` rejects an answer with it (`E_DESCRIBE`, section 14). `find` results carry `publisher` and `source` in the same way (9.6).
- **`source`** (since `spec-0.6.0`), for a relayed function, in a method entry and in a function answer: exactly `name`, the source's DNS name (2.1), `relayed_by`, the mesh's own host, and `takeover`, an `https://` URL where the source can take over publishing these cells (8.1). All three are required.
- **Facets** (since `spec-0.7.0`, C2, D121). A class answer, a function answer, and a `find` result (9.6) may carry `facets`, the catalogue entry's facets: an object of at most the five keys `domain`, `thing`, `measure`, `region` and `frequency`, each a list of 1 to 8 names (2.2) of at most 32 bytes, ascending and unique, and the object not empty (`E_DESCRIBE`). A `find` result carries `facets` when its entry has them. They are outside every hash, signed with the catalogue bundle, and absent when the entry has none. An object answer and a method entry of a class answer have none.
- **Extensions** (since `spec-0.7.0`, K9, D117). An object answer may carry `extensions`: the functions that extend its class (16.3), each `{"fn", "fn_hash", "publisher"}`, ascending by `fn` and unique, at least one (`E_DESCRIBE`); `publisher` is the host of `fn` (D108), and a function under any namespace may extend the class. Absent when none does; additive.
- **Labels** (since `spec-0.7.0`, K8, D116). `describe/{id}` accepts `N[label]` (16.7): the answer is the object's answer, with `resolved`, `{"call": <the object's call>, "resolutions": [<the lookup resolution>]}`, the lookup's `to` being the object's key encoding and its `asof` the instant the lookup was read as of. A `describe` by key has no `resolved`. A request of `N[label]` with no method, at `/cell`, answers the object's `describe` with HTTP 200 and `kind` `"object"`, with `resolved` saying the lookup was made.
- **The catalogue root** (since `spec-0.7.0`, C7, D122). `describe/<host>/catalog` answers in one call with `"kind": "catalog"`, the host, `rule` (the `https://<host>/catalog/rule` URL, where the catalogue's rule text is served), and `domains`: each `{"domain", "label", "names", "subjects", "top"}`, with `names` and `subjects` non-negative integers (the names it holds, and the subjects it covers), and `top` one to five `{"subject", "label", "source"}`: the subject's key encoding, its label, and its rank-1 source as a full name. The domains are by `subjects`, descending, then by `domain` ascending; an empty `domains` list is valid. Its shape is `schemas/describe-catalog.schema.json`. For example `{"domains": [{"domain": "earth", "label": "Earth", "names": 1, "subjects": 1, "top": [{"label": "rainfall region world", "source": "mesh.example.org/earth/monthly_rainfall", "subject": "mesh.example.org/catalog/subject(domain:\"earth\",measure:\"rainfall\",region:\"world\",thing:\"region\")"}]}], "host": "mesh.example.org", "kind": "catalog", "rule": "https://mesh.example.org/catalog/rule"}`.
- **Addresses** (since `spec-0.7.0`, R7). A facet value and a rank are not written in a cell address or a class name: the names of cells and classes carry neither. A page path names a page, not a cell, and may carry a facet value: `/catalog/<domain>` is such a page. A subject's page still addresses the subject by its key encoding.
- **Listed names** (since `spec-0.7.1`, D127). A mesh may **list** a function of another mesh: it holds the function's description and none of its cells (the reference mesh lists the functions of the hosts its operator names, read from each host's own catalogue). A `find` result (9.6) or a function answer of a listed name carries `listed`, the JSON `true`; `mesh`, the origin of the name's host, exactly `https://<host>` (for an unrooted host a loopback origin, 9.6); `publisher`, that host; and `last_seen`, the date (3.2) the listing mesh last reached that host. The four go together (`E_DESCRIBE`): `mesh` and `last_seen` are absent on a name the mesh holds, and `listed`, when present, is `true`, never `false` (`describe/function-listed`, `describe/find-result-listed`). The rest of a listed function answer is as for any function answer, checked against a held descriptor as any; a listed result has no cell or slice link on this mesh. A class answer, an object answer and a method entry are never listed (`invalid/describe-class-listed`). **A client that knows `listed` MUST present a listed result as held elsewhere, naming the mesh, and MUST read the name from that mesh**, resolving its host as any host (9.6, 9.10), never from the mesh that listed it: a read of a listed name there is `not_covered` with `E_LISTED_ELSEWHERE` (5.5). That the other host publishes the name is the listing mesh's statement, unsigned.
- **What points at a class** (provisional, the class layer). A class answer may carry `linked_from`: for each class the mesh has bound that has a key typed to this class, or a method whose return is an object of it, `{"class", "key"}` or `{"class", "method"}`, ascending by class, then keys before methods, then by name, unique and at least one. It is the mesh's own statement, covers only the classes bound there, and is outside every hash. Absent when nothing points at the class.
- **Rebuilt methods** (provisional, the class layer). A class answer may carry `from_parent`: an object from the name of each method that define rebuilt (16.3) to the full name of the parent's method whose body it has. It is read off the descriptors, not kept from define: a method is named when its body is the parent's as this class sees it (16.3), so one that the class's author wrote with exactly that text is named too, and nothing is lost by it, since the two are one function. A client shows `super_a` as "the parent's a, as this class sees it". It is outside every hash; absent when there is none.
- A client need not check the inside of `linked_from` and `from_parent`. In a function answer they are members of another kind, and refused (**Unknown members**, below).
- **Unknown members** (since `spec-0.7.1`, D127). **A client MUST ignore a member of a `find` result, a class answer or a function answer that it does not know**: it neither checks nor refuses it, and checks the rest as before (`describe/function-unknown-member`, `describe/class-unknown-member`, `describe/find-result-unknown-member`). For the describe check, a member it does not know is one that no describe answer or `find` result of this specification defines: a member this section defines for another kind is still refused (`class_hash` in a function answer, `listed` in a class answer), and an object answer, a catalogue answer and the objects inside any answer (method entries, `tests`, `source`, facets, extensions, `resolved`) keep their exact members. That room is for later revisions, as 9.6's is for the mesh document.
- **Short ids.** The short id of a cell or an object is the first 12 hex digits of its cell id or object id. A mesh MAY accept a short id where it accepts a cell id or object id (as `describe`'s `{id}`); one that names more than one cell or object it knows is answered `bad_request` with `E_SHORT_ID_AMBIGUOUS`. A short id is taken of a full id only: of a string that is not 64 lowercase hex digits it is `E_CANON_HEX`. A short id is a convenience for people: hashed data and receipts hold full ids.
- **`same_as`** is a reserved method name: a method returning a key of another class (16.2). It has no other meaning.

**The describe check.** A client checks a describe answer in this order and reports the first failure. What it holds decides how far it goes: the flattened class descriptors it holds, found by their hash and never by name (the class hash does not hold the name, 16.1), and, for step 6, the method functions' descriptors.

1. **Parse** the text as strict JSON (6.1), with that section's codes, `E_PARSE_JSON` and `E_PARSE_DUPLICATE_KEY`, not `E_DESCRIBE`.
2. **Shape** (`E_DESCRIBE` for every failure from here on): the answer matches its schema and the member rules above. Exactly the members of its `kind`, with their JSON types (since `spec-0.7.1`, once the unknown members of a class or function answer are set aside, above); a class name and method names in their forms (2.3, 2.2); `class_hash`, `fn_hash`, `object_id` 64 lowercase hex digits and `short_id` 12; `descriptor` with a class descriptor's structure; each `description` 1 to 1024 bytes valid by 3.5; an object's `methods` ascending and unique; `same_as` at least one object key, ascending and unique, each decoding (16.5); `object.keys` typed scalars valid by section 3; since `spec-0.6.0`, `tests` and `source` as above, and a function answer's shape; since `spec-0.6.1`, `publisher`, a string that is a DNS name (2.1; so a name with a path, an uppercase letter or a trailing dot is not one), and only in a class or function answer.
3. **Consistency**, which needs nothing held. For a class: `descriptor` is a class descriptor (16.1), `class_hash` is its hash, `methods` has exactly its method names, and each entry's `fn` is `<class>/<method>` (for an inherited method, `D/<method>`, 16.3) and its `fn_hash` the descriptor's; since `spec-0.6.1`, when `publisher` is present, it is the host of `class`, and for a function answer the host of `fn`, exactly (2.3): the domain of a later segment is not it. For an object: `object_id` is the id of `object`, `short_id` its first 12 hex digits, and `call` the object's call form. Since `spec-0.7.1`, a listed function answer has `mesh`, `publisher` and `last_seen`, its `mesh` the origin of the host of `fn` and its `last_seen` a date.
4. **The held class** is the descriptor whose class hash is the answer's `class_hash` (for an object, `object.class_hash`). A client holding none stops here: the answer passes on steps 1-3.
5. **Against the held class**. For a class answer, `descriptor` equals the held flattened descriptor byte for byte after canonicalisation (6.2) (step 3's hash already implies it). For an object answer, the object's key names are exactly the held class's keys; each value has its key's type (a class-typed key's is a `string` that is the key encoding of an object of that class, 16.5) and, for a `string` key, is canonical under its `key_normalisation` (16.4); and `methods` are the held class's method names, ascending.
6. **Against the held functions**. For a class answer, each method whose function descriptor the client holds (by its `fn_hash`) has as `args` exactly that function's arguments other than the class keys, and as `returns` exactly its `returns`. A method whose descriptor the client does not hold has its `args` and `returns` unchecked. Since `spec-0.6.0`, a function answer (`kind` `"function"`) is checked in the same way against its held descriptor: its `args`, all of them, and its `returns`.

### 16.9 Shadowing and reference classes

Shadowing and the reference-class nudge are mesh behaviour; neither changes verification.

- **Shadowing.** A mesh may know reference classes (for example a standard library's), each a class name bound to a class hash. When it binds a class name to another hash than the reference class of the same name, it says so in each answer that resolves the name: the envelope member `shadows` (5.5), `{"class": <name>, "reference": <the reference class hash>}`.
- **The nudge.** When a class is defined whose key types equal a reference class's (the same key names, types and normalisations, in the same order), a mesh may point the definer to that reference class. Define has no answer format yet (9.9); the member that will carry the nudge comes with it.
- **Not in `spec-0.5.0`**: the standard library's content, the `point` class and spatial lookups, slice-valued method returns (a method returns a scalar; a slice of a method is a slice read of its function, 15.13), sponsored defaults, and class policy on the licence walk (8.5).

### 16.10 Checks beside a figure

Provisional. A class may name, for a method, other methods that check it: `checked_by` (16.1). A **check** compares a figure with another source and answers one word. It is an ordinary method, recorded or computed, and its cell is an ordinary cell with its own receipt. **A check never takes a figure away, and is no input of it:** the figure, its receipt and every function hash are what they would be without it. A figure that must not be given at all is a matter of `stop` (15.12). When a request asks, the envelope says beside the figure what the checks on its way answer (`checks`, 5.5).

**What may be a check.** Its function returns a plain `string` (no `classes`), and every argument it takes, the class's keys included, is an argument of each method it checks, with the same name, type, `unit` and `classes`. Otherwise the class is refused (`E_CLASS_MEMBER`, 16.2 step 7). It may take fewer. It may read the figure it checks, and a check may have checks.

**What a check answers.** `agreed`: the two sources agree. `explained`: they differ, and somebody has said why. `not_agreed`: they differ, and nobody has. Anything else counts as `not_checked`: any other text, no value, a fault, a stop, a limit reached, any failure to work it out. Whether an explanation still holds when the difference has changed is a matter of the check's formula: compare amounts there, so that an explanation holds only for the exact amount it was given for.

**A subclass** adds checks and drops none: its lists are the parent's and its own together (16.2). A method that overrides, or that define rebuilds (16.3), keeps the checks of the parent's method of that name, and a check may itself be overridden. A check added to the parent later reaches the subclass, and its overrides, when the subclass is defined again (16.3). Until then a check that the subclass inherits as `D/c` may also be out of reach: when the class name `D` is bound to a new definition, no name is bound to the one the subclass names, `D/c` cannot be found (16.3), and the check counts as `not_checked`. A check that a subclass `S` adds for a method that it inherits and does not make its own has no effect on that method's figures: the cell read is the parent's, `D/m` (16.3), the same cell for every class, and its checks are those of `D`. To check it in `S`, override it there, as `super.m(...)` alone. The methods `super_m` that define makes have no checks.

**The checks of a figure as of A.** First its **way**: the figure's own cell and every cell that its evaluation as of A reads, at any depth, recorded or computed: the members of each list it reads, the cell whose `versions` it reads, and also a cell that gave no value and was caught (15.12). The members of a list are those of its lineage entry (15.13), no more and no fewer. So a list that is read whole counts whole, also where little of it comes into the figure: under `filter`, `group`, `follow` and `has_value` (the link and the target), a lookup without a bound, and a `for_each` that takes its members from the whole slice. Of a `where`, of a `for_each` that reads only the cells at its keys, and of a lookup that a bound narrows, only the cells found count. Then, for each cell of the way, of a function `C/m`: when the class name `C` is bound as of A to a class whose method `m` has the cell's function hash, the checks that its `checked_by` names for `m`.

- **Each is one cell:** the check `c` read as a method of an object of `C` (so `C/c`, or `D/c` when `C` inherits it, 16.3), with the figure's cell's arguments of the same names, as of A.
- **It is worked out as a request of its own** for that cell, with its own fuel (15.12). What it reads is not followed: no check is on the way because a check reads it.
- **It counts once,** however often the figure passes it.
- **An override answers for the cell it corrects.** When the body of `S/m` reads the parent's cell `D/m` by `super.m(...)` with its own arguments unchanged, and the checks of that `S/m` count, this read does not count the checks of `D/m`: `S/m` has them too, each as the method that `S` has. What lies below `D/m` counts all the same, and so do the checks of `D/m` itself when `super.m` is given other arguments or the figure reaches the cell by any other way.
- **A cell read as of an earlier instant T** (`asof(c, T)`, 15.7), and what it reads, has the checks its class has as of T, each as of T. The same check as of another instant is another one, and its call then ends in `?asof=<T>`.
- **A is the figure's instant:** the requested `asof`, or the mesh's now; for a `stale` answer the receipt's own `asof`. A check that a class has since A is on no way as of A.
- **The way is that of the evaluation as of A.** A mesh MUST NOT take it from the `inputs` of a receipt it kept: a figure kept because its value came out equal still names what it read before.
- **A shorter way misses checks.** A total that reads the rows directly passes no check of the days. Give such a total a check of its own.

**Asking.** The checks are given only when asked for, and only beside a value (`ok`, `stale`, `scenario`).

- At `/cell` and `/slice`, `dm_checks=1` is the last parameter of the query, after `fn_hash` and `asof`: `.../movement?account=1200&day=3&dm_checks=1`; after a call, `...(1200, 3)?dm_checks=1` or `...?asof=<instant>&dm_checks=1`. It belongs to the request, not to the cell URI, whose grammar (5.1) stays: a mesh takes it off before it reads the rest. No argument can have the name (2.4). With another value, or at another place, it is not taken off, and is refused as any `dm_` name is.
- In a batch (5.7) each request asks for itself, in the same form. A `whatif` request (5.9) has the member `"checks": true`; one with another value is malformed (`E_SCHEMA`). A job (5.5) gives what the request asked for.
- A calculation asked for by its text, where a mesh offers it, asks with the same member, and has the checks of what it reads. It is no method, and has none of its own.
- A mesh of an earlier revision refuses the parameter as a reserved name, and the member as one it does not know. The client then asks again without it, and does not know the checks.

**When not everything can be looked at.** A mesh may limit how much of a way it looks at. When it stops before the end, it gives what it knows with `unfinished` (5.5). A check that it has found but not worked out, for the same reason, is a `not_checked` and does not make the answer unfinished.

**What a reader may see.** A check cell that this reader would not be given, were he to ask for it (`unlicensed`, `payment_required`, 8.5), counts as `not_checked`, whatever it says, and is not named. `checks` therefore depends on the reader: a mesh MUST NOT serve an answer that has it to another reader from a cache, unless that one would be given the same.

**Another mesh's figures.** A cell of another mesh on the way, recorded or computed, whose checks this mesh does not know itself, whether it read the cell there or evaluated it here, is asked for there with `checks`, and what that mesh says is added: its counts, its first calls and its `unfinished`; `no_check` adds nothing. What lies below that cell is that mesh's to say; so when an override here reads its parent's cell there, what is said of that cell counts whole. What it says to this mesh, and would not say to this reader, is not passed on. When it does not say, or its answer cannot be passed on, the cell's function (its name and hash) counts as one `not_checked`, once, however many of its cells on the way are so: a thousand rates count once. It MUST NOT be passed over in silence. A mesh MAY learn from the other mesh's bindings (9.7) that a function belongs to no class that has checks for it: a recorded cell of it then counts nothing, and a computed one nothing either once the same is known of all that lies below it. A check that lies below two such cells is counted twice, since the counts do not name it.

**Older programs.** One that does not know `checked_by` refuses the class (`E_SCHEMA`, an unknown member), as it does any new member. One that does not know `checks` never sees it, since it does not ask. No hash, receipt or answer there is today changes: a class without `checked_by` keeps its hash, and adding a check gives the class another hash, and none of its functions.

*Rationale.* A figure that differs from another source is still the books' figure, so it is given, with the difference beside it. The word is never recorded by hand on the figure: it is worked out from the two sources, and again when one of them changes. It stands in the envelope because it is about everything below the figure as it is now, which no receipt of the figure could state without being signed anew at every change below it. The worst word comes with the counts, so that one day in 2,200 is seen, and seen to be one.

## Appendix A: collected ABNF

```
; RFC 5234 core rules: ALPHA, DIGIT. lower = %x61-7A.
cell-uri      = "cell://" namespace "/" name [ "?" query ]
query         = params [ "&" asof-param ] / asof-param
params        = param *( "&" param )
param         = name "=" arg-value
asof-param    = "asof=" instant
arg-value     = "*" / *( literal / pct-encoded )
literal       = ALPHA / DIGIT / "-" / "." / "_" / "~" / ":"
pct-encoded   = "%" UPHEX UPHEX
UPHEX         = DIGIT / %x41-46

namespace     = dns-name *( "/" segment )
segment       = name / dns-name                  ; since spec-0.6.1 (2.3): a label only, no authority
function-name = namespace "/" name               ; <= 512 chars; the last segment is a name
dns-name      = label 1*( "." label )            ; <= 253 chars, last label not all digits
label         = ( lower / DIGIT ) [ *61( lower / DIGIT / "-" ) ( lower / DIGIT ) ]
name          = lower *( lower / DIGIT ) *( "_" 1*( lower / DIGIT ) )   ; <= 64 chars
key-ref       = dns-name "#" 16HEXLOW

number        = [ "-" ] ( "0" / %x31-39 *DIGIT ) [ "." *DIGIT %x31-39 ]   ; not "-0", <= 128 chars
date          = 4DIGIT "-" 2DIGIT "-" 2DIGIT                               ; a real day, 0001..9999
instant       = date "T" 2DIGIT ":" 2DIGIT ":" 2DIGIT "." 6DIGIT "Z"     ; seconds 00-59
integer       = [ "-" ] ( "0" / %x31-39 *DIGIT )                           ; not "-0", <= 128 chars (spec-0.7.3)
year          = 4DIGIT                                                     ; 0001..9999 (spec-0.7.3)
month         = 4DIGIT "-" 2DIGIT                                          ; 0001-01..9999-12 (spec-0.7.3)
HEXLOW        = DIGIT / %x61-66

blob          = 64HEXLOW ":" ( "0" / %x31-39 *DIGIT ) ":" media-type     ; length <= 2^53 - 1
media-type    = restricted-name "/" restricted-name                       ; <= 128 chars
restricted-name = ( lower / DIGIT ) *( lower / DIGIT / "!" / "#" / "$" / "&" / "-" / "^" / "_" / "." / "+" )

index-unit    = "index:" 4DIGIT [ "-" 2DIGIT [ "-" 2DIGIT ] ] "=" number   ; units.md 2.4, value > 0, <= 64 chars

input-entry   = 64HEXLOW / slice-entry                                    ; 8.1
slice-entry   = "slice:" 64HEXLOW ":" 64HEXLOW                            ; slice id, members hash (15.13)
```

The formula dialect (section 15). A PEG: alternatives are tried in order; tokens by longest match
(15.2), whitespace (SP, HTAB, LF) between any two tokens.

```
formula-body   = expr
expr           = or-expr / if-expr / let-expr
if-expr        = "if" expr "then" expr "else" expr
let-expr       = "let" name "=" expr "in" expr
or-expr        = and-expr *( "or" and-expr )
and-expr       = not-expr *( "and" not-expr )
not-expr       = "not" not-expr / cmp-expr
cmp-expr       = cat-expr [ cmp-op cat-expr ]                    ; no chains
cmp-op         = "=" / "<>" / "<" / "<=" / ">" / ">="
cat-expr       = add-expr *( "&" add-expr )
add-expr       = mul-expr *( ( "+" / "-" ) mul-expr )
mul-expr       = unary *( ( "*" / "/" ) unary )
unary          = 1*"-" postfix / power                           ; "-" never takes a power
power          = postfix [ "^" *"-" postfix ]                    ; no chains
postfix        = primary *( "." ( name / qualified-name ) "(" [ read-arg *( "," read-arg ) ] ")" )   ; 16.3
primary        = formula-literal / read / call / variable / "(" expr ")"
formula-literal = number-literal [ unit-suffix ] / string / date / instant / "true" / "false"
read           = ( qualified-name / alias ) [ pin ] "(" [ read-arg *( "," read-arg ) ] ")"
pin            = "@" 64LHEX                                      ; spec-0.4.2, requests only (5.8)
read-arg       = [ arg-label ] ( "*" / range / expr )                ; "*" followed by "," or ")"
range          = "[" expr ".." expr "]"
call           = builtin "(" [ call-arg *( "," call-arg ) ] ")"  ; and "if", "and", "or" (15.3)
call-arg       = [ arg-label ] ( lambda / expr )
lambda         = name "->" expr / "(" name *( "," lambda-key ) ")" "->" expr
lambda-key     = name / name ":" name                 ; provisional: the open argument, and its name in the body
arg-label      = name ":"
variable       = name
qualified-name = dns-name *( "/" segment ) "/" name              ; longest match (15.2 L3); a run after "/" with "." or "-" is a
                                                                 ; segment only when "/" follows it (spec-0.6.1)
alias          = "@" name *( "/" name )
unit-suffix    = *( SP / HTAB ) unit-literal                     ; the longest listed unit (15.2 L6)
number-literal = ( "0" / %x31-39 *DIGIT ) [ "." *DIGIT %x31-39 ]  ; canonical, non-negative
string         = DQUOTE *( string-char / 2DQUOTE ) DQUOTE      ; string-char: 3.5, not DQUOTE
builtin        = <a word naming a built-in of 15.7, any case>
unit-literal   = <a unit of units.md other than "1", or an index unit>
```

A call (5.8), a request: the same tokens, read by the types of the callee's positions (since `spec-0.5.0`).

```
call           = callee [ pin ] ( "(" [ call-arg *( "," call-arg ) ] ")" / "[" call-scalar "]" )
                 [ "." ( name / qualified-name ) "(" [ call-arg *( "," call-arg ) ] ")" ] [ "?asof=" instant ]
callee         = qualified-name / alias / name                   ; a bare name through the alias map
call-arg       = [ name ":" ] ( "*" / object / call-scalar )      ; "[" label "]" only before a method
object         = qualified-name "(" [ call-arg *( "," call-arg ) ] ")"   ; class-typed positions only
call-scalar    = string / unquoted
unquoted       = [ "-" ] number-literal / date / instant / 1*DIGIT ( "D" / "M" / "Y" ) / word / request-token
word           = ALPHA *( ALPHA / DIGIT / "_" )                   ; true and false included
request-token  = 1*DIGIT 1*( ALPHA / DIGIT / "_" )                ; since spec-0.6.0 (C3): a digit-led word, with an ALPHA,
                                                                  ; and not a number, date, instant or period
```
