"""Exact weighted-stack identities and actual detached raw witness covers."""

from itertools import product
import json

from .compose_batches import Transition
from .semantic_batches import Producer, verify_batch
from .weighted_witnesses import WitnessForest


def identities(weights, counts):
    # Independent symbolic forest keeps leaf depths solely to check the exact
    # accounting identity; this is not storage retained by WitnessForest.
    stack, mass, cost = [], 0, 0
    for i, weight in enumerate(weights):
        node = (weight, 0, {i: 0})
        mass += weight
        while stack and stack[-1][0].bit_length() <= node[0].bit_length():
            left = stack.pop()
            depths = {key: depth + 1 for tree in (left, node) for key, depth in tree[2].items()}
            node = (left[0] + node[0], 1 + max(left[1], node[1]), depths)
            cost += node[0]
            assert node[1] <= node[0].bit_length() - 1
            counts['symbolic_merges'] += 1
        stack.append(node)
        ranks = [x[0].bit_length() - 1 for x in stack]
        assert all(a > b for a, b in zip(ranks, ranks[1:]))
        assert sum(x[0] for x in stack) == mass
        actual = sum(weights[key] * depth for tree in stack for key, depth in tree[2].items())
        assert cost == actual <= mass * (mass.bit_length() - 1)
        entropy_envelope = sum(x[0] * (1 + mass.bit_length() - rank) for x, rank in zip(stack, ranks))
        assert entropy_envelope <= 12 * mass
        counts['symbolic_prefixes'] += 1


def actual(fanouts, budget, counts):
    source = Producer(width=14, budget=budget)
    genesis = source.checkpoint
    pieces, expected = [], []
    for i, fanout in enumerate(fanouts):
        labels = [b'a', b'a'] + [f'{i}:{j}'.encode() for j in range(fanout)] if fanout else []
        raw = b','.join(labels) + b'|' + str(i).encode()
        old, new, packet = source.batch((raw,))
        pieces.append(Transition(old, new, (raw,), packet))
        expected.append(tuple(source.source.rows[1:]))
    del source
    forest = WitnessForest(genesis)
    for i, piece in enumerate(pieces):
        forest.push(piece)
        concatenated, updates, forwards, old_slots = [], 0, 0, 0
        previous = genesis
        for root in forest.roots:
            transition = root.transition
            assert transition.old == previous
            rows, work = verify_batch(transition.old, transition.new,
                                      transition.records, transition.packet)
            concatenated.extend(rows)
            updates += work['updates']; forwards += work['forwards']; old_slots += work['old_slots']
            assert root.height <= root.rank and work['old_slots'] <= root.mass
            previous = transition.new
        assert previous == forest.tip == piece.new
        assert tuple(concatenated) == expected[i]
        assert updates == forest.mass == piece.new.net.cut - 1
        assert forwards == forest.forwards and old_slots <= forest.mass
        h = forest.mass.bit_length() - 1
        assert len(forest.roots) <= h + 1
        assert sum(root.mass * (2 + h - root.rank) for root in forest.roots) <= 12 * forest.mass
        counts['actual_prefixes'] += 1
    counts['actual_merges'] += forest.merges
    counts['actual_merge_mass'] += forest.merge_mass
    counts['actual_rows'] += forest.mass
    counts['actual_forwards'] += forest.forwards


def main():
    counts = dict(symbolic_prefixes=0, symbolic_merges=0, actual_prefixes=0,
                  actual_merges=0, actual_merge_mass=0, actual_rows=0, actual_forwards=0)
    for weights in product((1, 2, 3, 7, 16), repeat=6):
        identities(weights, counts)
    for h in range(1, 20):
        identities(tuple(1 << j for j in reversed(range(h))) + (1 << h,), counts)
        identities(tuple((1 << j) - 1 for j in range(1, h + 1)), counts)
    for fanouts in ((0, 1, 2, 0, 16, 1, 31, 0, 3),
                    (32, 0, 0, 0, 1, 0, 64, 0),
                    tuple((i * 11) % 13 for i in range(24))):
        for budget in (56, 448):
            actual(fanouts, budget, counts)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
