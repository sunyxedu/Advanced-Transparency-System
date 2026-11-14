"""Independent full-tree references for the streaming Merkle observer."""

import json
from dataclasses import replace
from random import Random

from .check_recomputed_lde import rejected
from .streamed_merkle import (MerkleStream, Opening, branch_hash, leaf_hash, prefix,
                              scan, verify_opening)


def materialized(context, values, width):
    """Retain every complete tree level, independently of streaming carries."""
    tag = prefix(context, len(values), width)
    levels = [[leaf_hash(tag, width, i, x) for i, x in enumerate(values)]]
    height = 1
    while len(levels[-1]) > 1:
        old = levels[-1]
        levels.append([branch_hash(tag, height, i << (height - 1), old[i], old[i + 1])
                       for i in range(0, len(old), 2)])
        height += 1
    openings = tuple(Opening(i, value, tuple(level[(i >> depth) ^ 1]
                                           for depth, level in enumerate(levels[:-1])))
                     for i, value in enumerate(values))
    return levels[-1][0], openings


def main():
    rng, context = Random(202611145), b'actual streamed Merkle paths'
    counts = dict(trees=0, openings=0, hashes=0, tamper_rejections=0,
                  malformed_rejections=0, peak_frontier=0)
    for log_size in range(9):
        size = 1 << log_size
        values = tuple(rng.randrange(1 << 16) for _ in range(size))
        root, paths = materialized(context, values, 2)
        choices = ((), (0,), (size - 1,), tuple(range(size)),
                   tuple(sorted(rng.sample(range(size), min(7, size)))))
        for targets in choices:
            (actual, openings), stats = scan(context, size, 2, iter(values), targets)
            assert actual == root and openings == tuple(paths[i] for i in targets)
            assert stats['leaf_hashes'] == size and stats['branch_hashes'] == size - 1
            assert stats['path_digests'] == len(targets) * log_size
            assert stats['peak_frontier'] <= max(1, log_size)
            for opening in openings:
                assert verify_opening(context, size, 2, root, opening) == values[opening.index]
                counts['openings'] += 1
            counts['trees'] += 1
            counts['hashes'] += size * 2 - 1
            counts['peak_frontier'] = max(counts['peak_frontier'], stats['peak_frontier'])
        victim = paths[size // 2]
        mutations = [replace(victim, value=victim.value ^ 1),
                     replace(victim, index=True), replace(victim, siblings=victim.siblings + (b'x'*32,))]
        if log_size:
            mutations += [replace(victim, index=victim.index ^ 1),
                          replace(victim, siblings=(b'x'*32,) + victim.siblings[1:])]
        for bad in mutations:
            counts['tamper_rejections'] += rejected(lambda: verify_opening(context, size, 2, root, bad))
        counts['tamper_rejections'] += rejected(lambda: verify_opening(context+b'x', size, 2, root, victim))
        counts['tamper_rejections'] += rejected(lambda: verify_opening(context, size, 2, b'x'*32, victim))
        for bad in (values[:-1], values + (0,), (True,) + values[1:], (1 << 16,) + values[1:]):
            counts['malformed_rejections'] += rejected(lambda: scan(context, size, 2, iter(bad)))
    for targets in ([0], (0, 0), (1, 0), (-1,), (4,), (True,)):
        counts['malformed_rejections'] += rejected(lambda: MerkleStream(context, 4, 2, targets))
    observer = MerkleStream(context, 1, 2)
    counts['malformed_rejections'] += rejected(observer.finish)
    observer.push(9)
    observer.finish()
    counts['malformed_rejections'] += rejected(observer.finish)
    counts['malformed_rejections'] += rejected(lambda: observer.push(9))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
