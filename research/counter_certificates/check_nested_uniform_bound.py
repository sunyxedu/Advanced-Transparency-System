"""Check the probability ledger and realize the matched direct-work family on actual spatial states."""

from hashlib import sha256
from itertools import combinations, product
from math import comb
from random import Random

from check_nested_routing import count
from collections import Counter
import nested_postings as hist
import nested_routing as route
from nested_uniform_bound import budget, ceil_log2


def exact_tapes():
    # Enumerate the entire tiny family, with a writer free to select any of the listed traces
    # after seeing both draws. A bad draw collides on that epoch's complete, fixed key set.
    universe = range(8)
    salts = tuple(range(1, 16, 2))
    options = tuple(combinations(universe, 2))
    def bad(pair, a):
        return len({((k*a) & 15) >> 2 for k in pair}) == 1
    masks = {pair: {a for a in salts if bad(pair, a)} for pair in options}
    assert all(len(seeds)*4 <= 2*len(salts) for seeds in masks.values())
    union = set()
    total = 0
    for first, second in product(options, repeat=2):
        actual = set(product(masks[first], masks[second]))
        assert all(bad(first, a) and bad(second, b) for a, b in actual)
        assert len(actual) == len(masks[first])*len(masks[second])
        union.update(actual)
        total += len(actual)
    assert len(union) <= total
    return len(options)**2, len(union)


def probability():
    checks = 0
    for width, bits, group, tags in ((64, 1, 4, 10), (256, 2, 4, 40), (256, 3, 8, 31),
                                     (2048, 3, 16, 80), (16384, 4, 32, 400)):
        for m, sigma in product((1, 2, 7, 41), (0, 64, width)):
            bound = budget(width, bits, group, tags, m, sigma)
            if bound.max_bad_epochs < bound.all_input_cap:
                k = bound.max_bad_epochs+1
                left = (1 << ((width+1)*m+sigma+2*ceil_log2(m+1)+2))*comb(bound.all_input_cap, k)
                assert left*(group*(group-1))**k <= (1 << (tags*k))
            checks += 1
    return checks


def adversarial_trace_invariance():
    # Fix the trace independently of the RNG used for the buffers. Different salts may
    # change the physical root; they must not change close times, positions or key order.
    fixed = Random(108)
    p = route.Profile(128, 2, 8, 10)
    rows = [[(k, hist.Node.single(i, sha256(i.to_bytes(8, "big")).digest()))]
            for i, k in enumerate(fixed.choices(range(99), k=920))]
    def layout(call):
        first_draws = tuple(i for i, op in enumerate(call.steps)
                            if getattr(op, "change", None) is not None and op.change.candidate is not None)
        return (len(call.steps), first_draws,
                tuple(layout(c) for c in call.full.children) if call.full else None)
    reference = None
    for seed in (0, 19, 923):
        archive = route.Archive(p, Random(seed))
        signature = []
        for batch in rows:
            call = archive.add(batch)
            signature.append((layout(call), tuple(sorted((loc, tuple(pge.local.inner.groups))
                                                          for loc, pge in archive.pages.items()))))
        if reference is not None:
            assert reference == signature
        reference = signature
    return len(rows)


def lower(levels):
    bits, group, width = 2, 4, 64
    p = route.Profile(width, bits, group, 10)
    model = route.Archive(p, Random(19))
    keys, shift = 1 << (bits*levels), width-bits*levels
    ordinal = 0
    def add(key):
        nonlocal ordinal
        leaf = hist.Node.single(ordinal, sha256(ordinal.to_bytes(8, "big")).digest())
        old = model.root
        proof = model.add([(key, leaf)])
        assert p.seal(route.verify_call(p, 0, 0, old, [(key, leaf.ref)], proof)) == model.root
        ordinal += 1
        return proof
    per_prefix = bits*levels*group+1
    def prefix_for(i):
        return int(format(i%keys, f"0{bits*levels}b")[::-1], 2)
    for i in range(per_prefix*keys):
        add((prefix_for(i) << shift)+(i//keys))
    warm = ordinal
    covered = {key >> shift for key in model.tips}
    covered.update(start >> shift for level, start in model.pages if level >= levels)
    assert len(covered) == keys
    assert all(len(v.edges) == p.arity for (l, _), v in model.pages.items() if l < levels)
    assert sum(l < levels for l, _ in model.pages) == (keys-1)//(p.arity-1)
    bound = (group-1)*(keys-1)//(p.arity-1)
    n = max(2*bound, warm)
    stats = Counter()
    for i in range(n):
        count(add((prefix_for(i) << shift)+(i//keys)+per_prefix), stats)
    pending = sum(v.local.state.header.count for (l, _), v in model.pages.items() if l < levels)
    assert pending <= bound and stats["admissions"] >= levels*(n-pending)
    return dict(physical_levels=levels, covered_prefixes=keys, all_distinct=True, warm=warm, fresh=n, pending_upper_bound=bound,
                pending_now=pending, local_admissions=stats["admissions"])


if __name__ == "__main__":
    print(dict(exact_tapes=exact_tapes(), finite_bounds=probability(),
               salt_invariant_steps=adversarial_trace_invariance()))
    for height in (2, 3):
        print(lower(height))
