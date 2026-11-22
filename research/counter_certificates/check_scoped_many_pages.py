"""Check the optimal spatial fragmentation and verify binary, flat and many-way composition."""

from itertools import product
import json
from random import Random

from check_scoped_page_contract import h, reject
from monotone_graph import Reader
from scoped_many_pages import ManyWork, merge_many, verify_many, verify_many_reader
from scoped_page_contract import Suite, Work


def source(suite, sets):
    memory, first, nodes = {}, {}, []
    for t, keys in enumerate(sets):
        rows = []
        for p in sorted(keys):
            old = memory.get(p, h((p, "initial")))
            first.setdefault(p, old)
            memory[p] = old if (p+t) % 3 == 0 else h((p, t))
            rows.append((p, old, memory[p]))
        nodes.append(suite.build(rows))
    expected = [(p, first[p], memory[p]) for p in sorted(first)]
    return nodes, expected


def optimum(node, colors):
    if not node.entering.count:
        return (), 0, 0
    if node.entering.count == 1:
        color = colors[node.entering.base]
        return color, len(color), 1
    left, right = node.children()
    a, la, ga = optimum(left, colors)
    b, lb, gb = optimum(right, colors)
    if a is not None and a == b:
        return a, len(a), 1
    return None, la+lb, ga+gb


def audit(suite, sets):
    nodes, expected = source(suite, sets)
    roots = [n.summary for n in nodes]
    colors = {p: tuple(i for i, s in enumerate(sets) if p in s) for p, _, _ in expected}
    actual = suite.build(expected)
    _, fragments, groups = optimum(actual, colors)
    results = {}
    for flat, name in ((False, "spatial"), (True, "flat")):
        gen, checked = ManyWork(), ManyWork()
        out, packet = merge_many(suite, nodes, flat=flat, work=gen)
        assert suite.entries(out) == expected and out.summary == actual.summary
        assert verify_many(suite, roots, packet, work=checked) == actual.summary
        assert gen.fragments == checked.fragments and gen.groups == checked.groups
        if flat:
            assert gen.fragments == sum(map(len, sets))
        else:
            assert (gen.fragments, gen.groups) == (fragments, groups)
            assert gen.splits == gen.fragments - sum(bool(s) for s in sets)
        reject(lambda: verify_many(suite, roots, packet[:-1]))
        reject(lambda: verify_many(suite, roots, packet + b"x"))
        results[name] = dict(bytes=len(packet), fragments=gen.fragments, groups=gen.groups, verifier_hashes=checked.hashes)

    total_wire = splits = 0

    def binary(lo, hi):
        nonlocal total_wire, splits
        if lo == hi:
            return suite.empty
        if hi-lo == 1:
            return nodes[lo]
        half = (lo+hi)//2
        a, b = binary(lo, half), binary(half, hi)
        work = Work()
        c, proof = suite.stitch(a, b, work=work)
        assert suite.verify(a.summary, b.summary, proof) == c.summary
        total_wire += len(proof)
        splits += work.opens
        return c

    assert binary(0, len(nodes)).summary == actual.summary
    results["binary"] = dict(bytes=total_wire, opens=splits)
    return results


def modified():
    suite = Suite(h("modified"), 5)
    nodes, _ = source(suite, [{0, 2, 3}, {2, 3, 8}, {3, 8, 11}])
    generated, received = [], []
    original, good = merge_many(suite, nodes, emit_union=lambda n: generated.append(n.summary))
    roots = [n.summary for n in nodes]
    assert verify_many_reader(suite, roots, Reader(good), emit_union=received.append) == original.summary
    assert generated == received and sum(d.count for d in received) == original.summary.count
    rejected = 0
    for off in range(len(good)):
        mutant = good[:off] + bytes([good[off] ^ 1]) + good[off+1:]
        try:
            result = verify_many(suite, roots, mutant)
        except ValueError:
            rejected += 1
            continue
        # A differently encoded valid partition must give the same union.
        assert result == original.summary
    bad = suite.build((p, h("wrong") if p == 3 else v, w) for p, v, w in suite.entries(nodes[2]))
    for flat in (True, False):
        reject(lambda: merge_many(suite, [*nodes[:2], bad], flat=flat))
    reject(lambda: verify_many(suite, [*roots[:2], bad.summary], good))
    return rejected


def run():
    s = Suite(h("optimal partitions"), 11)
    choices = [{0, 2, 3} & {p for j, p in enumerate((0, 2, 3)) if mask >> j & 1} for mask in range(8)]
    count = 0
    for sets in product(choices, repeat=3):
        audit(s, sets)
        count += 1
    audit(s, [])
    rng = Random(331)
    for _ in range(30):
        audit(s, [{rng.randrange(120) for _ in range(rng.randrange(16))} for _ in range(rng.randrange(2, 20))])
    reverse = [{int(f"{t:08b}"[::-1], 2)} for t in range(256)]
    shared = [set(range(64)) | {128+t} for t in range(96)]
    return dict(exhaustive_triples=count, mutation_rejections=modified(),
                reversed_singletons=audit(s, reverse), common_region=audit(s, shared))


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
