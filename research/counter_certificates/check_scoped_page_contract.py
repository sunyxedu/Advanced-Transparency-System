"""Compare detached scoped merges to direct memory trajectories and the native-prefix telescope."""

from hashlib import sha256
from itertools import combinations
import json
from random import Random

from scoped_page_contract import Desc, Suite, Work


def h(value):
    return sha256(str(value).encode()).digest()


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("accepted inconsistent segment or malformed disclosure")


def checked(suite, a, b):
    work, verified_work = Work(), Work()
    merged, proof = suite.stitch(a, b, work=work)
    assert suite.verify(a.summary, b.summary, proof, work=verified_work) == merged.summary
    assert work.opens == verified_work.opens
    expected = dict((p, (v, w)) for p, v, w in suite.entries(a))
    for p, v, w in suite.entries(b):
        old, boundary = expected.get(p, (v, v))
        assert boundary == v
        expected[p] = old, w
    rows = [(p, *pair) for p, pair in sorted(expected.items())]
    assert suite.entries(merged) == rows and suite.build(rows).summary == merged.summary
    return merged, proof, work


def prefix_set(keys, bits):
    return {(depth, key >> (bits - depth)) for key in keys for depth in range(bits)}


def exhaustive():
    bits = 3
    s = Suite(h("scoped memory"), bits)
    sets = [set(v) for n in range(5) for v in combinations((0, 1, 3, 7), n)]
    count = mismatches = 0
    for i, a in enumerate(sets):
        for j, b in enumerate(sets):
            A = s.build((p, h((p, 0)), h((p, 1))) for p in sorted(a))
            B = s.build((p, h((p, 1)), h((p, 2))) for p in sorted(b))
            joined, proof, cost = checked(s, A, B)
            assert cost.opens <= 2*len(prefix_set(a, bits) & prefix_set(b, bits) & prefix_set(a ^ b, bits))
            assert s.from_wire(joined.summary.wire()) == joined.summary
            reject(lambda: s.verify(A.summary, B.summary, proof + b"x"))
            if cost.opens:
                reject(lambda: s.verify(A.summary, B.summary, proof[:-1]))
                bad = proof[:-1] + bytes([proof[-1] ^ 1])
                reject(lambda: s.verify(A.summary, B.summary, bad))
            for x in a & b:
                broken = s.build((p, h("changed") if p == x else h((p, 1)), h((p, 2))) for p in sorted(b))
                reject(lambda: s.stitch(A, broken))
                reject(lambda: s.verify(A.summary, broken.summary, proof))
                mismatches += 1
            for k, c in enumerate(sets):
                C = s.build((p, h((p, 2 if p in b else 1)), h((p, i, j, k))) for p in sorted(c))
                D, _, _ = checked(s, joined, C)
                E, _, _ = checked(s, B, C)
                F, _, _ = checked(s, A, E)
                assert D.summary == F.summary
                count += 1
    return dict(associative_triples=count, rejected_wrong_values=mismatches)


def temporal():
    rng = Random(229)
    suite = Suite(h("temporal scopes"), 11)
    waves = [{rng.randrange(1 << 11) for _ in range(rng.randrange(50))} for _ in range(48)]
    waves[10:12] = [set(range(250)), set(range(250))]
    memory, leaves = {}, []
    for t, wave in enumerate(waves):
        rows = []
        for p in sorted(wave):
            before = memory.get(p, h(("init", p)))
            memory[p] = h((p, t)) if rng.randrange(4) == 0 else before
            rows.append((p, before, memory[p]))
        leaves.append(suite.build(rows))
    opens = sites = joins = 0

    def fold(lo, hi):
        nonlocal opens, sites, joins
        if hi - lo == 1:
            return leaves[lo], prefix_set(waves[lo], suite.bits)
        mid = rng.randrange(lo + 1, hi)
        a, pa = fold(lo, mid)
        b, pb = fold(mid, hi)
        out, _, work = checked(suite, a, b)
        opens += work.opens
        joins += 1
        sites += len(pa & pb)
        return out, pa | pb

    _, union = fold(0, len(leaves))
    assert sites == sum(len(prefix_set(w, suite.bits)) for w in waves) - len(union) and opens <= 2 * sites
    same = leaves[10]
    changed, _, work = checked(suite, same, leaves[11])
    assert work.opens == work.hashes == 0 and changed.entering is same.entering and changed.leaving is leaves[11].leaving
    return dict(chronological_joins=joins, opened_branches=opens, common_native_prefix_sites=sites)


def edge_cases():
    s = Suite(h("limits"), 63)
    nodes = s.build((p, h(p), h(p)) for p in (0, (1 << 63) - 1))
    assert nodes.summary.height == 63
    reject(lambda: s.build([(4, h(4), h(4)), (4, h(4), h(4))]))
    reject(lambda: s.from_wire(Desc(0, 1, 1, h(0), h(0)).wire()))
    reject(lambda: s.from_wire(s.empty.summary.wire() + bytes(1)))
    assert s.seal(nodes.summary) != Suite(h("other"), 63).seal(nodes.summary)


if __name__ == "__main__":
    edge_cases()
    print(json.dumps(exhaustive() | temporal(), sort_keys=True))
