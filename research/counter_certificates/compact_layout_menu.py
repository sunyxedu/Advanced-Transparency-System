"""Preserve every optimal integer batch size using fewer independently certified tree roots."""

from packed_digit_runs import require


def active_ranges(base,prices,positions):
    values=[v+(base[j] if j<len(base) else 0) for j,v in enumerate(prices)]
    intervals=[]
    for j,b in enumerate(values):
        lo,hi=1,positions
        for t,c in enumerate(values):
            if t>j:
                lo=max(lo,-((c-b)//(t-j)))
            elif t<j:
                hi=min(hi,(c-b)//(j-t))
        intervals.append((lo,hi))
    return intervals


def smallest(intervals,profiles,minimum,positions):
    """Exact cardinality within the supplied candidate family, on the compressed lower-envelope intervals."""
    if not positions:
        return (0,),dict(elementary_ranges=0,search_nodes=0)
    endpoints=sorted({1,positions+1,*(p for lo,hi in intervals if lo<=hi for p in (lo,hi+1))})
    m=len(endpoints)-1
    covers=[]
    for x in profiles:
        mask=0
        for j,(lo,hi) in enumerate(intervals):
            if lo<=hi and x[j]==minimum[j]:
                for bit,p in enumerate(endpoints[:-1]):
                    if lo<=p<=hi:
                        mask|=1<<bit
        covers.append(mask)
    target=(1<<m)-1
    live=[i for i,a in enumerate(covers) if a and not any(
        i!=j and a&b==a and (a!=b or j<i) for j,b in enumerate(covers))]
    owners=[[i for i in live if covers[i]>>j & 1] for j in range(m)]
    require(all(owners),"missing a batch cardinality")
    best=tuple(live)
    visited={}
    nodes=0
    def work(done,selected):
        nonlocal best,nodes
        nodes+=1
        if done==target:
            if len(selected)<len(best):
                best=tuple(selected)
            return
        if len(selected)>=len(best) or len(selected)>=visited.get(done,len(best)+1):
            return
        visited[done]=len(selected)
        left=target & ~done
        gain=max((covers[i]&left).bit_count() for i in live)
        if len(selected)+(left.bit_count()+gain-1)//gain>=len(best):
            return
        bit=min((j for j in range(m) if left>>j & 1),key=lambda j:len(owners[j]))
        for i in sorted(owners[bit],key=lambda i:(-(covers[i]&left).bit_count(),i)):
            work(done|covers[i],(*selected,i))
    work(0,())
    return tuple(sorted(best)),dict(elementary_ranges=m,search_nodes=nodes,undominated=len(live))
