"""Check rank witnesses after discarding intermediate sorted data."""

from collections import Counter
from dataclasses import replace
import json
from random import Random

from coarse_rank_catalog import Catalog, Chunk, Dense, DenseShape, SortedShape
from packed_digit_runs import Layout, Packed, merge


def rejects(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('accepted modified catalog evidence')


def check():
    rng = Random(101)
    counts = Counter()
    p = Layout(4, 4)
    for chunk_words in (1, 3, 8):
        ctx = b'catalog test fixture'
        levels = []
        for j in range(32):
            truth = sorted(rng.choice((0, 4, 4, 8, 15)) for _ in range(7))
            data = Packed.from_values(p, truth)
            node = Catalog(SortedShape(ctx, len(truth), p, chunk_words), data)
            while levels and levels[-1][0].shape.entries == len(truth):
                other, old, before = levels.pop()
                data, bits = merge(old, data)
                truth = sorted(before+truth)
                node = Catalog(SortedShape(ctx, len(truth), p, chunk_words), data, (other, node), bits)
                assert node.base is None
                counts['route_only_manifests'] += 1
            levels.append((node, data, truth))
            assert [node.digit(i) for i in range(len(truth))] == truth
            for digit in range(16):
                proof = node.open(digit)
                assert node.shape.frequency(node.tree.root, digit, proof) == truth.count(digit)
                require_false = replace(proof, left=-1)
                rejects(lambda: node.shape.frequency(node.tree.root, digit, require_false))
                first = proof.chunks[0]
                bad = replace(proof, chunks=(Chunk(bytes((first.body[0]^1,))+first.body[1:],
                                             first.siblings),)+proof.chunks[1:])
                rejects(lambda: node.shape.frequency(node.tree.root, digit, bad))
                counts['frequencies'] += 1
        for size in (1, 7, 16, 29):
            shape = DenseShape(ctx, size, chunk_words, 2)
            truth = [rng.randrange(60000) for _ in range(size)]
            dense = Dense(shape, truth)
            for i in range(size):
                assert shape.count(dense.tree.root, i, dense.open(i)) == truth[i]
                counts['dense_cells'] += 1
    return dict(**counts, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
