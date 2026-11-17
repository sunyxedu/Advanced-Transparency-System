"""Check two-subrange reconstruction and identical cold proofs across archive budgets."""

from collections import Counter
from hashlib import sha256
import json
from random import Random

from coarse_rank_accelerated import AcceleratedTape
from coarse_rank_summaries import SummaryProfile, SummaryTape, read


def compare(s, g, u, k, budget):
    p = SummaryProfile(sha256(b'spaced historical levels').digest(),12,s,g,u,k,budget)
    reference = SummaryTape(p)
    by_spacing = {j: AcceleratedTape(p,j,seed=11+j) for j in (1,2,3,5)}
    rows, pins, rng = [], [], Random(722)
    for i in range(475):
        slots = reference.positions.slots
        slot = slots if i % 5 == 0 else rng.choice((0,slots-1,rng.randrange(slots)))
        rows.append(slot)
        reference.append(slot)
        pin = reference.pin()
        for backend in by_spacing.values():
            backend.append(slot)
            assert backend.pin() == pin
        if i in (1, 4, 17, 31, 75, 129, 249, 374, 474):
            pins.append(pin)
    reference.detach()
    result = []
    for spacing, backend in by_spacing.items():
        backend.detach()
        trace = Counter()
        for depth, level in enumerate(backend.levels):
            for prefix, node in enumerate(level):
                for height, group in enumerate(node.catalogs):
                    for n, (_, cat) in enumerate(group):
                        old = reference.levels[depth][prefix].catalogs[height][n][1]
                        assert cat.tree.root == old.tree.root
                        assert (cat.base is not None) == (height % spacing == 0)
                        if cat.base is not None:
                            trace['retained_sorted_words'] += len(cat.base.words)
                        size = cat.shape.entries
                        start = rng.randrange(size)
                        for lo, hi in ((start, start), (start, min(size,start+k*u)),
                                       (size-1,size), (0,min(size,k*u))):
                            work = Counter()
                            packed = cat.slice(lo,hi,work)
                            assert packed.size == hi-lo and packed.words == old.slice(lo,hi).words
                            h = height % spacing
                            words = (hi-lo+u-1)//u
                            assert work['nodes'] <= (1 << (h+1))-1
                            assert work['leaf_windows']+work['merged_windows'] <= (h+1)*words+(1 << (h+1))
                            trace['checked_slices'] += 1
                            trace['merged_windows'] += work['merged_windows']
        for pin in pins:
            for slot in sorted({0,pin.slots-1,pin.slots//2}):
                proof = backend.prove(pin,slot)
                assert proof == reference.prove(pin,slot)
                assert read(p,pin,slot,proof) == max(i for i in range(pin.rows) if rows[i] == slot)
                trace['identical_detached_proofs'] += 1
        directories = [e.directory for level in backend.positions.edges for e in level if e.directory is not None]
        assert directories
        result.append(dict(spacing=spacing, private_prefix_cells=sum(q.count for q in directories), **trace))
    assert result[0]['retained_sorted_words'] > result[-1]['retained_sorted_words']
    return dict(digit_bits=s, charged_tables=budget is not None, profiles=result)


if __name__ == '__main__':
    print(json.dumps(dict(cases=[compare(2,4,2,2,1486),compare(5,4,4,2,None)],
                          timing_run=False, complete_sota_confirmed=False), indent=2))
