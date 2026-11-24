"""Compare the one-pass native source normalizer with independent raw frames and whole-history interning."""

from itertools import product

import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from shared_policy_postings import SharedPostings


def standalone(policy, cuts, raw, labels):
    terms = set()
    statements = []
    base = 0
    def visit(node):
        value = node.ref
        if value.count == 1:
            terms.add(('atom', value.first, node.value))
        else:
            a, b = node.children
            kind = 'carry' if value.count.bit_count() == 1 else 'fold'
            terms.add((kind, a.ref, b.ref))
            visit(a)
            visit(b)
    for end in cuts:
        entry, payloads = manifest.make(policy, base, raw[base:end], labels[base:end])
        statements.append(entry)
        for _, node in payloads:
            visit(node)
        base = end
    return statements, terms


def check_stream(raw, policies, calendars, label_traces):
    stream = SharedPostings(policies, calendars)
    actual = [[] for _ in policies]
    for body, names in zip(raw, zip(*label_traces, strict=True), strict=True):
        for j, entry in stream.append(body, names).items():
            actual[j].append(entry)
    per_role = []
    for j, (policy, cuts, labels) in enumerate(zip(policies, calendars, label_traces, strict=True)):
        wanted, terms = standalone(policy, cuts, raw, labels)
        assert actual[j] == wanted
        per_role.append(terms)
    union = set.union(*per_role)
    stats = {}
    for kind, count in [('atom', stream.atoms), ('carry', stream.carries), ('fold', stream.folds)]:
        assert count == sum(v[0] == kind for v in union)
        stats[kind] = [count, sum(sum(v[0] == kind for v in side) for side in per_role)]
    assert stream.raw_joins == len(raw) - len(raw).bit_count()
    return stream, actual, stats


def test():
    n = 9
    raw = [str(i % 4).encode() for i in range(n)]
    policies = [TreeHash.leaf(bytes([i])) for i in range(3)]
    trials = deferred = 0
    for cuts in product(([n], [2, 4, 8, n], [1, 5, n], [3, 7, n]), repeat=3):
        for seed in range(6):
            traces = []
            for j in range(3):
                rows = []
                for i in range(n):
                    keys = [b'common', b'common'] if (i + seed) % 3 else []
                    keys.extend([b'one', b'two'] if (i + j + seed) % 4 != 0 else [])
                    rows.append(keys)
                traces.append(rows)
            stream, _, stats = check_stream(raw, policies, cuts, traces)
            trials += 1
            deferred += stats['fold'][0] < stats['fold'][1] and stream.potential > stream.folds
    assert deferred
    print(dict(portfolios=trials, saved_folds_and_unused_potentials=deferred))


if __name__ == '__main__':
    test()
