"""Integrate the stock target posting work by moving the three true raw window boundaries."""

from functools import lru_cache
from bisect import bisect_left
from packed_digit_runs import require
from rank_page_cover import split_size


def posting_costs(grain):
    @lru_cache(None)
    def hashes(size):
        if not size or not size & (size - 1) and size >= grain:
            return 0
        if size == 1:
            return 1
        k = split_size(size)
        return 1 + hashes(k) + hashes(size - k)

    @lru_cache(None)
    def page(count, lo, hi, latest):
        if not count:
            return 0
        require(0 <= lo <= hi <= count, "incorrect original posting ranks")
        left, right = max(0,(hi if latest else lo) - 1), min(count, hi + 1)
        result = hashes(count)
        stack = [(0,count)]
        while stack:
            a,s = stack.pop()
            if a + s <= left or right <= a:
                result += hashes(s)
            elif not (left <= a and a + s <= right):
                k = split_size(s)
                stack.extend(((a,k),(a+k,s-k)))
        return result
    return hashes, page


def all_posting(dates, posts, profiles, grain):
    """Each list in profiles is an ordered run of (release, lo, hi, latest, per-key weight)."""
    flags = [[] for _ in range(dates[-1])]
    for key, positions in enumerate(posts.values()):
        for p in positions:
            flags[p].append(key)
    occupied = [p for p, xs in enumerate(flags) if xs]
    _, page = posting_costs(grain)
    total = moves = 0
    for family in profiles:
        if not family:
            continue
        latest = family[0][3]
        ranks = [[0,0,0] for _ in posts]
        pointers = [0,0,0]
        cost = 0
        for e,lo,hi,which,rate in family:
            require(which==latest and 0<=lo<=hi<=dates[e] and rate>=0,"mixed or invalid posting profile")
            touched={}
            bounds=dates[e],lo,hi
            for axis,(a,b) in enumerate(zip(pointers,bounds,strict=True)):
                delta=1 if b>a else -1
                first, stop = bisect_left(occupied,min(a,b)),bisect_left(occupied,max(a,b))
                for index in range(first,stop):
                    pos=occupied[index]
                    for key in flags[pos]:
                        if key not in touched:
                            touched[key]=page(*ranks[key],latest)
                        ranks[key][axis]+=delta
                        moves+=1
            cost+=sum(page(*ranks[k],latest)-old for k,old in touched.items())
            pointers=list(bounds)
            total+=rate*cost
    return total, moves
