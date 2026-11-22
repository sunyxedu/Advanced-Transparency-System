"""Optimize sampled page levels from the exact native hash demands of historical proof generators."""

from collections import Counter


def intervals(snapshot):
    """One count per uncached native join in a session, indexed by its own and nearest demanded level."""
    result=Counter()
    asked=snapshot.memo
    def walk(pid,a,n,ancestor):
        page=snapshot.page(pid)
        if n==0:
            return
        if n==1:
            if page.level:
                child=page.slots[a]
                walk(child,0,len(snapshot.page(child).slots),ancestor)
            return
        if (pid,a,n) in asked:
            ancestor=page.level
        if ancestor is not None:
            result[page.level,ancestor]+=1
        left=1<<((n-1).bit_length()-1)
        walk(pid,a,left,ancestor)
        walk(pid,a+left,n-left,ancestor)
    i=snapshot.head.page
    walk(i,0,len(snapshot.page(i).slots),None)
    return result


def weights(archive):
    single=Counter()
    for page,versions in zip(archive.pages,archive.samples,strict=True):
        single[page.level]+=sum(len(v) for v in versions.values)
    return tuple(single[h] for h in range(max(single,default=-1)+1))


def cost(asks,levels):
    return sum(amount for (lo,hi),amount in asks.items() if not any(lo<=h<=hi for h in levels))


def gaps(asks,height):
    table={}
    for a in range(-1,height):
        counts=[0]*height
        for (lo,hi),amount in asks.items():
            if a<lo:
                counts[hi]+=amount
        total=0
        for b in range(a+1,height+1):
            table[a,b]=total
            if b<height:
                total+=counts[b]
    return table


def cheapest(asks,space,archive_price=1,query_price=1):
    """Minimum nonnegative weighted price by a shortest path in the retained-level order."""
    if type(archive_price) is not int or type(query_price) is not int or min(archive_price,query_price)<0:
        raise ValueError("nonnegative integer prices required")
    height=len(space)
    edge=gaps(asks,height)
    best={-1:(0,())}
    for b in range(height+1):
        best[b]=min((value+query_price*edge[a,b]+(archive_price*space[b] if b<height else 0),
                     (*levels,b) if b<height else levels) for a,(value,levels) in best.items())
    return best[height]


def frontier(asks,space):
    """All nondominated (archive words, query hash work) pairs, including unsupported integer budgets."""
    height=len(space)
    edge=gaps(asks,height)
    best={-1:[(0,0,())]}
    for b in range(height+1):
        by_space={}
        for a,options in best.items():
            for size,work,levels in options:
                new=size+(space[b] if b<height else 0)
                price=work+edge[a,b]
                if new not in by_space or price<by_space[new][0]:
                    by_space[new]=(price,(*levels,b) if b<height else levels)
        rows=[]
        for size,(work,levels) in sorted(by_space.items()):
            if not rows or work<rows[-1][1]:
                rows.append((size,work,levels))
        best[b]=rows
    return best[height]
