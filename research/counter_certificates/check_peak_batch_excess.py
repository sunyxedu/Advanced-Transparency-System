"""Compare arbitrary compact-peak bracketings with full binary batch DP and height cuts."""

from functools import cache
import json
from random import Random

from banded_peak_log import Block, folded
from binary_batch_cost import minimax_internal_hashes, peak_batch_witness
from check_banded_peak_log import cut_counts, extra
from rfc_source_batch import aligned_widths


def peaks(n):
    start = 0
    result = []
    for w in aligned_widths(0,n):
        result.append(Block(start,w))
        start += w
    return tuple(result)


@cache
def bracketings(blocks):
    if len(blocks) == 1:
        return blocks
    return tuple(Block.join(a,b) for i in range(1,len(blocks))
                 for a in bracketings(blocks[:i]) for b in bracketings(blocks[i:]))


@cache
def direct(tree):
    if tree.size == 1:
        return (0,0)
    a,b = tree.children()
    left,right = direct(a),direct(b)
    return (0,*(1+max(left[t]+right[k-t] for t in range(max(0,k-b.size),min(k,a.size)+1))
                for k in range(1,tree.size+1)))


def check(tree, *, brute=False):
    witness = peak_batch_witness(tree)
    counts = cut_counts(tree)
    assert witness.extra == extra(tree.size,counts)
    assert witness.worst_internal == min(witness.batch*j+c-1 for j,c in enumerate(counts))
    assert witness.optimal_internal == minimax_internal_hashes(tree.size,witness.batch)
    if brute:
        costs = direct(tree)
        assert witness.worst_internal == costs[witness.batch]
        assert witness.extra == max(v-minimax_internal_hashes(tree.size,k) for k,v in enumerate(costs) if k)
    return witness.extra


def main():
    cases = brute = 0
    distribution = {}
    for n in range(1,512):
        for tree in bracketings(peaks(n)):
            delta = check(tree,brute=n<=63)
            distribution[delta] = distribution.get(delta,0)+1
            cases += 1
            brute += n<=63
    rng = Random(237)
    wide = 0
    for n in ((1<<64)-1,(1<<63)+43,*[rng.randrange(1,1<<64) for _ in range(96)]):
        blocks = peaks(n)
        for reverse in (False,True):
            check(folded(blocks,Block.join,forward=reverse))
            wide += 1
        parts = list(blocks)
        while len(parts)>1:
            i = rng.randrange(len(parts)-1)
            parts[i:i+2] = [Block.join(parts[i],parts[i+1])]
        check(parts[0])
        wide += 1
    for invalid in (None, Block(1,1), Block.join(Block(0,1),Block(1,2)),
                    Block.join(Block(0,2),Block(2,2)),Block.join(Block(0,2),Block(3,1))):
        try:
            peak_batch_witness(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted an invalid maximal peak decomposition")
    return dict(all_bracketings_through_511=cases,full_batch_dp=brute,large_width_shapes=wide,
                by_extra=distribution)


if __name__ == "__main__":
    print(json.dumps(main(),sort_keys=True))
