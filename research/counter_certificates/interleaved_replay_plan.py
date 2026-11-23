"""Plan which original items a bounded relay can pass directly into a prescribed second ordering."""

from packed_digit_runs import require


def _permutation(order, weights):
    n = len(order)
    require(all(type(i) is int and 0 <= i < n for i in order) and len(set(order)) == n,
            'a target row must refer to each original emission exactly once')
    require(len(weights) == n and all(type(x) is int and x >= 0 for x in weights), 'invalid replay weights')


def peak(order, selected):
    """Minimum held rows if an item read at its use can pass straight through."""
    ranked = {v: i for i, v in enumerate(sorted(selected))}
    return max((ranked[v]-j for j,v in enumerate(x for x in order if x in ranked)), default=0)


class Best:
    """Prefix maxima with immutable predecessor IDs for reconstruction."""
    def __init__(self, n):
        self.data = [(0,-1)]*(n+1)

    def put(self, k, entry):
        while k < len(self.data):
            if entry > self.data[k]:
                self.data[k] = entry
            k += k & -k

    def through(self, k):
        best = (0,-1)
        while k:
            best = max(best,self.data[k])
            k &= k-1
        return best


def _trace(end, parents):
    chosen = set()
    while end != -1:
        row, end = parents[end]
        chosen.add(row)
    return chosen


def _monotone(rows, bins, weights):
    if not rows:return set()
    best = Best(1+max(bins))
    parents = []
    for v,k in zip(rows,bins,strict=True):
        score, parent = best.through(k+1)
        best.put(k+1,(score+weights[v],len(parents)))
        parents.append((v,parent))
    return _trace(best.through(len(best.data)-1)[1],parents)


def one_slot(order, weights):
    """Exact maximum weight for a single reusable slot, using the two last target ranks."""
    ranks = [0]*len(order)
    for j,v in enumerate(order):ranks[v]=j
    maxima = {}
    parents = []
    winner = (0,-1)
    for v,x in enumerate(ranks):
        added = []
        for j, lookup in maxima.items():
            # The new target rank may precede the largest, but must follow the second largest.
            score,parent = lookup.through(j+1 if j<x else x+1)
            state = score+weights[v],len(parents)
            parents.append((v,parent))
            added.append((max(j,x),min(j,x)+2,state))
        maxima[x] = Best(x+1)
        singleton = weights[v],len(parents)
        parents.append((v,-1))
        added.append((x,1,singleton))
        for largest, second, entry in added:
            maxima[largest].put(second,entry)
            winner=max(winner,entry)
    return _trace(winner[1],parents)


def choose(order, capacity, weights=None, *, exact_one=False):
    require(type(capacity) is int and capacity>=0,'invalid local row capacity')
    n=len(order)
    weights=[1]*n if weights is None else weights
    _permutation(order,weights)
    all_items=set(range(n))
    if peak(order,all_items)<=capacity:return all_items
    if capacity==1 and exact_one:return one_slot(order,weights)
    width=capacity+1
    ranks=[0]*n
    for k,v in enumerate(order):ranks[v]=k
    candidates=[]
    for offset in {0,width//2}:
        candidates.append(_monotone(order,[(x+offset)//width for x in order],weights))
        candidates.append(_monotone(range(n),[(x+offset)//width for x in ranks],weights))
    result=max(candidates,key=lambda s:sum(weights[i] for i in s))
    require(peak(order,result)<=capacity,'invalid blocked replay schedule')
    return result
