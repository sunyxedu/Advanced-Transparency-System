"""Exact old prefix selects after later arrivals and compressed space accounting."""

from collections import defaultdict
import json
from random import Random

from coarse_rank_postings import Gaps, PrefixPositions


def check():
    probes = coded = samples = 0
    for width in range(1, 16):
        positions = sorted({(1 << k)-1 for k in range(width+1)})
        for stride in (1, 3, 8):
            direct = Gaps(width, stride)
            direct.append((1 << width)-1)
            assert direct.select(0) == (1 << width)-1
            gaps = Gaps(width, stride)
            for position in positions:
                gaps.append(position)
            assert [gaps.select(i) for i in range(gaps.size)] == positions
            assert gaps.bits == sum(2*(x-y).bit_length()-1 for x,y in zip(positions, [-1]+positions))
    for width, digit, stride in ((8, 3, 4), (11, 2, 5), (14, 4, 8)):
        rng = Random(width)
        tree = PrefixPositions(width, digit, stride)
        truth = defaultdict(list)
        for row in range(min(1 << width, 1700)):
            slot = tree.slots if row % 5 == 0 else rng.randrange(tree.slots)
            occurrence = tree.append(slot)
            for depth in range(tree.depth+1):
                prefix = tree.prefix(slot, depth)
                truth[depth,prefix].append(row)
                assert tree.count(depth, prefix) == len(truth[depth,prefix])
            assert occurrence == len(truth[tree.depth,slot])
        for (depth, prefix), rows in truth.items():
            assert [tree.ordinal(depth, prefix, i) for i in range(len(rows))] == rows
            probes += len(rows)
        edges = [edge for level in tree.edges for edge in level]
        assert len(edges) < 2*tree.slots+tree.depth
        coded += sum(edge.bits for edge in edges)
        samples += sum(len(edge.samples) for edge in edges)
        # Concavity bounds each parent's total gap codes by n*(1+2*digit).
        assert sum(edge.bits for edge in edges) <= tree.rows*tree.depth*(1+2*digit)
    return dict(selects=probes, coded_bits=coded, sampled_positions=samples, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
