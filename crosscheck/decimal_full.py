#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The full decimal set (spec-0.7.2, SPEC 11, 15.9; D134) as vectors of the kind decimal, for crosscheck/run.sh --full.

The set is a directory of 53 gzip files of JSON lines (one case per line, written by tools/gen_decimal_full.py; a
release asset, not in git). Its checksums are vectors-full/decimal/SHA256SUMS.

    python crosscheck/decimal_full.py DIR [SUMS]

checks DIR against the sums (default vectors-full/decimal/SHA256SUMS): one problem per missing file, per file whose
SHA-256 differs, and per *.jsonl.gz file the sums do not list, printed to stderr, exit 1. Otherwise it prints one
vector per line, {"id": "decimal-full/<file>-<i>", "kind": "decimal", "description": "full set", "valid": true, "op",
"cases": [case], "results": [result]}, with the op and case of tools/gen_vectors_x_sample.py (op_of, case_of).
"""

import gzip
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_vectors_x_sample as XS  # noqa: E402

SUMS = ROOT / "vectors-full" / "decimal" / "SHA256SUMS"


def _listed(sums_path):
    out = {}
    for row in pathlib.Path(sums_path).read_text(encoding="utf-8").splitlines():
        if row.strip():
            digest, name = row.split()
            out[name] = digest
    return out


def check_sums(directory, sums_path):
    """One problem string per missing file, per file whose SHA-256 differs, and per *.jsonl.gz file the sums do not
    list; [] when all match."""
    directory = pathlib.Path(directory)
    listed = _listed(sums_path)
    problems = []
    for name, digest in sorted(listed.items()):
        path = directory / name
        if not path.is_file():
            problems.append(f"missing: {name}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            problems.append(f"checksum differs: {name}")
    for path in sorted(directory.glob("*.jsonl.gz"), key=lambda p: p.name):
        if path.name not in listed:
            problems.append(f"not in the sums: {path.name}")
    return problems


def cases(directory):
    """(file name without .jsonl.gz, i, op, case, result) for every line: files in name order, lines in file order."""
    for path in sorted(pathlib.Path(directory).glob("*.jsonl.gz"), key=lambda p: p.name):
        name = path.name[:-len(".jsonl.gz")]
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for row in fh:
                line = json.loads(row)
                yield name, line["i"], XS.op_of(name), XS.case_of(name, line), line["result"]


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    sums = argv[2] if len(argv) == 3 else SUMS
    problems = check_sums(argv[1], sums)
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1
    for name, i, op, case, result in cases(argv[1]):
        vec = {"id": f"decimal-full/{name}-{i}", "kind": "decimal", "description": "full set", "valid": True,
               "op": op, "cases": [case], "results": [result]}
        sys.stdout.write(json.dumps(vec, ensure_ascii=False, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
