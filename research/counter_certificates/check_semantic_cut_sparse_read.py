"""Independent dense-oracle checks of sparse decoded membership, conflicts, and very large cutoffs."""

from random import Random

from semantic_cut_replay import EMPTY, EMPTY_TAIL, Bounds, Gap, Head, Tail, demand, positions
from semantic_cut_sparse_read import answer, knowledge, original_prefix


def check():
    rng = Random(90821)
    tested = 0
    for _ in range(600):
        n = rng.randint(1, 18)
        truth = rng.randrange(1 << n)
        posts = tuple(positions(truth))
        cuts = [i for i in range(1, n) if not rng.randrange(5)] + [n]
        qs = []
        for _ in range(4):
            a = rng.randrange(n + 1)
            qs.append((a, rng.randint(a, n), bool(rng.randrange(2))))
        family, before = (Head, EMPTY) if rng.randrange(2) else (Tail, EMPTY_TAIL)
        blocks, reference, a = [], [], 0
        for b in cuts:
            after = None if b == n and rng.randrange(2) else family.of(truth & ((1 << b) - 1))
            blocks.append(Bounds.between(a, b, before, after))
            reference.append(Gap.between(a, b, before, after))
            before, a = after, b
        got = original_prefix(n, {0: blocks}, {0: posts}, {0: qs})
        exact = [g.first_stop(truth, demand(truth, qs)) for g in reference]
        assert got == max((t for g, t in zip(reference, exact) if t > g.start), default=0)
        for t in range(n + 1):
            raw = truth & ((1 << t) - 1)
            known, uncertain = knowledge(blocks, tuple(positions(raw)), t)
            expected_positive = expected_unknown = 0
            for g in reference:
                yes, pending = g.partial(raw, (1 << t) - 1)
                expected_positive |= yes
                expected_unknown |= pending
            assert tuple(known.elements(0, n)) == tuple(positions(expected_positive))
            assert tuple(uncertain.elements(0, n)) == tuple(positions(expected_unknown))
            tested += 1
    n = 4 * 10**15
    almost_all = [Bounds.between(0, n, EMPTY, Head(n - 1, 1, n - 1))]
    state = knowledge(almost_all, (), 0)
    assert answer(state, 0, n, True) == (n - 1,) and answer(state, 0, 1, False) == ()
    assert answer(state, n // 2, n // 2 + 2, False) == (n // 2, n // 2 + 1)
    return tested


if __name__ == "__main__":
    import json
    print(json.dumps(dict(dense_sparse_residuals=check(), sparse_horizon=4 * 10**15)))
