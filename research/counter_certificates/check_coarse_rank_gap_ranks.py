"""Check every exclusive rank boundary and row-path translation after later writes."""

from bisect import bisect_left
import json
from random import Random

from coarse_rank_postings import Gaps, PrefixPositions


def check():
    rng = Random(824)
    boundaries = paths = 0
    for w in range(1, 11):
        for stride in (1, 3, 8, 19):
            for values in ([], [0], [(1 << w)-1], sorted(rng.sample(range(1 << w), 1 << (w-1)))):
                gaps = Gaps(w, stride)
                for n in values:
                    gaps.append(n)
                for stop in range((1 << w)+1):
                    assert gaps.rank(stop) == bisect_left(values, stop)
                    boundaries += 1
    for w, s, g in ((8,2,4),(9,3,8),(10,4,3)):
        index, rows = PrefixPositions(w,s,g), []
        for i in range(178):
            slot = index.slots if i % 3 == 0 else rng.randrange(index.slots)
            index.append(slot)
            rows.append(slot)
        for i, slot in enumerate(rows):
            for stop in {0, i, i+1, len(rows)}:
                expected = [sum(index.prefix(x,d) == index.prefix(slot,d) for x in rows[:stop])
                            for d in range(index.depth+1)]
                assert index.lengths(slot,stop) == expected
                paths += 1
    return dict(exclusive_ranks=boundaries, historical_paths=paths, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
