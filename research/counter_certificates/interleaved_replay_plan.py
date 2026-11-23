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


def merge_ready(orders, selected):
    """Emit each lane's ready prefix, preserving the source order of newly available local rows."""
    size=sum(map(len,orders))
    positions=[0]*len(orders)
    active=[[(j,v) for j,v in enumerate(seq) if v in selected] for seq in orders]
    cursors=[0]*len(orders)
    owners={v:k for k,seq in enumerate(orders) for v in seq}
    require(set(owners)==set(range(size)),'lanes do not partition the source')
    result=[]
    for i in sorted(selected):
        k=owners[i]
        while cursors[k]<len(active[k]):
            j,v=active[k][cursors[k]]
            if v>i:break
            result.extend(orders[k][positions[k]:j+1])
            positions[k]=j+1;cursors[k]+=1
    for k,seq in enumerate(orders):
        result.extend(seq[positions[k]:])
    return result


def two_lanes(orders, capacity, weights, *, exact_one=False):
    require(len(orders)==2,'expected two independently ordered consumers')
    plans=[]
    for seq in orders:
        source=sorted(seq)
        ranks={v:j for j,v in enumerate(source)}
        local=[ranks[v] for v in seq]
        local_weights=[weights[i] for i in source]
        requested={0,capacity,capacity//2,capacity-capacity//2}
        plans.append({b:{source[i] for i in choose(local,b,local_weights,exact_one=exact_one)}
                      for b in requested})
    best=None
    for left,right in ((0,capacity),(capacity,0),(capacity//2,capacity-capacity//2),(capacity,capacity)):
        chosen=plans[0][left]|plans[1][right]
        order=merge_ready(orders,chosen)
        if peak(order,chosen)<=capacity:
            score=sum(weights[i] for i in chosen)
            if best is None or score>best[0]:best=(score,order,chosen)
    return best[1],best[2]


def exact_forward(order,capacity,weights):
    """Solve a fixed target order by enumerating all possible tuples of its greatest surviving ranks."""
    from itertools import combinations
    _permutation(order,weights)
    require(type(capacity) is int and capacity>=0,'invalid exact relay capacity')
    if capacity<=1 or peak(order,set(order))<=capacity:
        return choose(order,capacity,weights,exact_one=True)
    n=len(order)
    rank=[0]*n
    for i,item in enumerate(order):rank[item]=i
    # Each range-maximum table is keyed by the b largest target ranks of a previous state.
    tables={}
    previous=[]
    records=[]
    best=(0,-1)
    for item,r in enumerate(rank):
        if len(previous)>=capacity:
            for held_ranks in combinations(previous,capacity):
                top=tuple(sorted(held_ranks))
                full=tuple(sorted((*top,r)))
                # The dropped rank has to be smaller than every rank in the new tuple.
                limit=full[0]
                table=tables.get(top,{})
                initial=sum(weights[order[j]] for j in top)
                score,parent=initial,-1
                while limit:
                    score,parent=max((score,parent),table.get(limit,(0,-1)))
                    limit &= limit-1
                entry=score+weights[item],len(records)
                records.append((parent,item,top if parent<0 else ()))
                best=max(best,entry)
                index=full[0]+1
                out=tables.setdefault(full[1:],{})
                while index<=n:
                    out[index]=max(entry,out.get(index,(0,-1)))
                    index+=index & -index
        previous.append(r)
    selected=set()
    node=best[1]
    while node>=0:
        node,item,start=records[node]
        selected.add(item)
        selected.update(order[j] for j in start)
    short=set(sorted(range(n),key=lambda j:weights[j],reverse=True)[:capacity])
    return selected if best[0]>=sum(weights[j] for j in short) else short


def obstruction(orders,chosen,capacity):
    """A bounded set of original row IDs of which at least one must spill."""
    size=sum(map(len,orders))
    delta=[0]*(size+1)
    waits=[]
    for seq in orders:
        latest=-1
        for rid in seq:
            if rid not in chosen:continue
            if rid<latest:
                delta[rid]+=1;delta[latest]-=1
                waits.append((rid,latest))
            latest=max(latest,rid)
    active=0
    for cut,change in enumerate(delta):
        active+=change
        if active>capacity:
            stopped=[(v,h) for v,h in waits if v<=cut<h][:capacity+1]
            return {x for pair in stopped for x in pair}
    return set()


def near_full(orders,capacity,limit):
    """Decide whether at most limit whole-row retransmissions suffice across independent consumers."""
    n=sum(map(len,orders))
    require(type(capacity) is int and capacity>=0 and type(limit) is int and limit>=0 and
            sorted(x for seq in orders for x in seq)==list(range(n)),'invalid joint relay requests')
    def search(chosen,left):
        conflict=obstruction(orders,chosen,capacity)
        if not conflict:return chosen
        if left:
            for x in sorted(conflict):
                success=search(chosen-{x},left-1)
                if success is not None:return success
        return None
    return search(set(range(n)),min(limit,n))
