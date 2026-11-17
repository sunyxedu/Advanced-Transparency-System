"""Compare monotone sample predecessor with all parent positions and collisions."""

from bisect import bisect_left
import json
from random import Random

from coarse_rank_sample_directory import IndexedPositions


def check():
    ranks = reps = cells = 0
    for collide in (False, True):
        for width,g in ((7,1),(9,3),(11,5)):
            index = IndexedPositions(width,2,g,17,collide)
            edge, rng = index.make_edge(), Random(81)
            values = sorted(rng.sample(range(1 << width), (1 << width)*3//4))
            for pos in values:
                edge.append(pos)
            for stop in range((1 << width)+1):
                assert edge.rank(stop) == bisect_left(values,stop)
                if stop:
                    lo, hi = edge.sample_range(stop)
                    assert hi-lo <= width and edge.samples[lo][1] < stop
                    assert hi == len(edge.samples) or edge.samples[hi][1] >= stop
                ranks += 1
            assert edge.directory.count <= (width+1)*edge.representatives
            assert edge.representatives == (len(edge.samples)-1)//width
            cells += edge.directory.count
            reps += edge.representatives
            tiny = index.make_edge()
            tiny.append(0)
            assert tiny.directory is None and tiny.rank(1) == 1
    return dict(exclusive_ranks=ranks, indexed_representatives=reps, distinct_prefix_cells=cells,
                forced_hash_collisions=True, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
