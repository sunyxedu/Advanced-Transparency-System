"""Exact build-work and retained-payload tradeoffs for a fixed cold-reader group budget."""

from itertools import accumulate


def schedules(time, space, slots):
    time, space = tuple(time), tuple(space)
    n = len(time)
    if (len(space) != n or type(slots) is not int or slots < 1 or
            any(type(x) is not int or x < 0 for series in (time,space) for x in series)):
        raise ValueError("expected equal nonnegative time and space vectors and a positive budget")
    t, b = (0,*accumulate(time)), (0,*accumulate(space))
    if n <= slots:
        return {(t[n],b[n]): tuple(range(n))}
    if slots == 1:
        return {(sum(t),sum(b)): (0,)*n}
    previous = {(i,i): {(0,0): None} for i in range(n+1)}
    decisions = {}
    for free in range(1,slots+1):
        current = {(i,i): {(0,0): None} for i in range(n+1)}
        for length in range(1,n+1):
            for lo in range(n+1-length):
                hi = lo+length
                if length <= free:
                    current[lo,hi] = {(t[hi]-t[lo],b[hi]-b[lo]): None}
                    continue
                costs = {}
                for root in range(lo,hi):
                    group_t, group_b = t[root+1]-t[lo], b[root+1]-b[lo]
                    for left in current[lo,root]:
                        for right in previous.get((root+1,hi),()):
                            price = group_t+left[0]+right[0], group_b+left[1]+right[1]
                            costs[price] = root, left, right
                best_space = None
                frontier = {}
                for price in sorted(costs):
                    if best_space is None or price[1] < best_space:
                        best_space = price[1]
                        frontier[price] = costs[price]
                decisions[lo,hi,free] = current[lo,hi] = frontier
        previous = current

    results = {}
    for price in previous[0,n]:
        starts = list(range(n))
        todo = [(0,n,slots,price)]
        while todo:
            lo, hi, free, pair = todo.pop()
            if hi-lo > free:
                root, left, right = decisions[lo,hi,free][pair]
                starts[root] = lo
                todo.extend(((lo,root,free,left),(root+1,hi,free-1,right)))
        results[price] = tuple(starts)
    return results
