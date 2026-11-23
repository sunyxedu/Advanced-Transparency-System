"""Independently enumerate ragged tree path unions, then compare every paid prefix to canonical SHA."""

from hashlib import sha256
from itertools import combinations
from random import Random

from block_lifetime_archive import Reader, pack_archive
from block_lifetime_directory import Publisher, answer
from insured_lifetime_directory import Insured, path_union


def parents(i, n):
    height = (n - 1).bit_length()
    return {(j, i >> (j+1)) for j in range(height) if (((i >> (j+1)) * 2 + 1) << j) < n}


def token(x):
    return sha256(str(x).encode()).digest()


def check():
    probes = 0
    for size in range(1, 14):
        for k in range(size + 1):
            for chosen in combinations(range(size), k):
                expected = set().union(*(parents(i, size) for i in chosen))
                assert len(expected) == path_union(chosen, size)
                probes += 1
    accepted = rejected = 0
    for width in (1, 3, 9, 33, 120):
        rng = Random(414)
        simple, policy = Publisher(1), Insured(width)
        history = [{}]
        for t in range(160):
            keys = sorted({rng.randrange(80) for _ in range(rng.randrange(16))})
            frame = {token(k): token((t, k)) for k in keys}
            if t % 5 == 0 and history[-1]:
                k = next(iter(history[-1]))
                frame[k] = history[-1][k]
            simple.append(frame)
            policy.append(frame)
            history.append(history[-1] | frame)
            if t == 159:
                policy.flush()
            if not policy.pending:
                assert policy.joins <= simple.joins
                assert policy.roots[-1] == simple.roots[-1]
        reader = Reader(pack_archive(policy))
        for t, state in enumerate(history):
            for k in (token(0), token(t % 80), token('missing')):
                assert answer(policy.roots[t], k, reader.open(t, k)) == state.get(k)
        for _, budget, spent, changed in policy.decisions:
            assert spent <= budget
            accepted += changed
            rejected += not changed
        assert sum(b for _, b, _, _ in policy.decisions) == simple.joins
    assert accepted and rejected
    print(probes, 'path unions;', accepted, 'chosen alternate and', rejected, 'canonical batches')


if __name__ == '__main__':
    check()
