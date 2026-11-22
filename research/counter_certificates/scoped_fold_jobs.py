"""Prepare same-statement binary and multiway fold jobs from independently replayed VM page lists."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from scoped_many_pages import ManyWork, merge_many, verify_many
from scoped_page_contract import Suite, Work


def prefix(suite, nodes):
    headers = b"".join(n.summary.wire() for n in nodes)
    return sha256(b"SCledger" + suite.domain + pack(">I", len(nodes)) + headers).digest(), headers


def compare(directory, output, write_jobs):
    suite = Suite(bytes.fromhex((directory / "scope-domain").read_text().strip()))
    nodes = []
    with (directory / "leaf-rows.jsonl").open() as rows:
        for line in rows:
            nodes.append(suite.build((i, bytes.fromhex(a), bytes.fromhex(b)) for i, a, b in json.loads(line)))
    ledger, headers = prefix(suite, nodes)
    root_list = [n.summary for n in nodes]
    count = len(nodes)
    report = dict(segments=count, page_visits=sum(d.count for d in root_list),
                  ledger=ledger.hex(), root_manifest_bytes=len(headers))
    output.mkdir(parents=True, exist_ok=True)
    args = b"SCfold01" + bytes([suite.bits]) + suite.scope + pack(">I", count) + headers
    binary_wire = bytearray()
    binary_gen, binary_check = Work(), Work()

    def balanced(lo, hi):
        if hi == lo:
            return suite.empty
        if hi-lo == 1:
            return nodes[lo]
        half = (lo+hi)//2
        a, b = balanced(lo, half), balanced(half, hi)
        c, witness = suite.stitch(a, b, work=binary_gen)
        assert suite.verify(a.summary, b.summary, witness, work=binary_check) == c.summary
        binary_wire.extend(pack(">I", len(witness)) + witness)
        return c

    combined = balanced(0, count)
    expected = b"SCclaim1" + bytes([suite.bits]) + suite.scope + pack(">I", count) + ledger + combined.summary.wire()
    report.update(distinct_pages=combined.summary.count, result=suite.seal(combined.summary).hex())
    report["binary"] = dict(interface_bytes=len(binary_wire), verifier_hashes=binary_check.hashes,
                            opened_branches=binary_gen.opens)
    if write_jobs:
        (output / "expected").write_bytes(expected)
        (output / "binary.input").write_bytes(args + b"\x00" + binary_wire)
    for flat, name in ((False, "spatial"), (True, "flat")):
        gen, checked = ManyWork(), ManyWork()
        top, witness = merge_many(suite, nodes, flat=flat, work=gen)
        assert top.summary == combined.summary and verify_many(suite, root_list, witness, work=checked) == top.summary
        report[name] = dict(interface_bytes=len(witness), verifier_hashes=checked.hashes,
                            spatial_groups=gen.groups, fragments=gen.fragments, opened_branches=gen.splits)
        if write_jobs:
            (output / (name+".input")).write_bytes(args + b"\x01" + witness)
    (output / "cost.json").write_text(json.dumps(report, sort_keys=True) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--jobs", nargs="*", default=[], help="roles for which to retain guest inputs")
    options = parser.parse_args()
    total = {}
    for directory in sorted(options.service.iterdir()):
        if (directory / "leaf-rows.jsonl").is_file():
            total[directory.name] = compare(directory, options.output / directory.name, directory.name in options.jobs)
    if not total:
        parser.error("service folder contains no independently replayed leaf rows")
    print(json.dumps(total, sort_keys=True))


if __name__ == "__main__":
    main()
