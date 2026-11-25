"""Optimal priced complete RFC block placements across the entire authentic publication calendar."""

from numbers import Rational
from native_complete_block_cache import forest_problem
from packed_digit_runs import require


def merged(a,b):
    """Two nonnegative-slope lists on the same discrete ancestor potential grid."""
    i=j=0;out=[]
    while i<len(a) and j<len(b):
        if a[i][0]<b[j][0]:out.append(a[i]);i+=1
        elif a[i][0]>b[j][0]:out.append(b[j]);j+=1
        else:
            out.append((a[i][0],a[i][1]+b[j][1],a[i][2]+b[j][2]));i+=1;j+=1
    out.extend(a[i:]);out.extend(b[j:]);return out


def priced(jobs,price,*,leaves=True,compact=True,compiled=None,prepaid=(),tariffs=None):
    """Ties are bypassed. Exact integral or rational rates stay exact without computing a breakpoint quotient."""
    require(price>=0,"negative price for native retention")
    if tariffs is not None:
        require(len(tariffs)==len(jobs.child) and all(q>=0 for q in tariffs),"invalid per-word prices")
    prepaid=set(prepaid)
    _,_,roots,p,fixed=compiled if compiled is not None else forest_problem(jobs,prepaid)
    hcuts=[-1]*len(p);ops=dict(bins=0,probes=0,states=0);path=[0]

    def explicit(v):
        path.append(p[v]);cs=jobs.child[v]
        left=explicit(cs[0]) if cs else None
        right=explicit(cs[1]) if cs else None
        quote=price if tariffs is None else tariffs[v]
        purchase=(0 if v in prepaid else quote)+(left[-1]+right[-1] if cs else 0)
        path.pop();out=[]
        for j,t in enumerate(path):
            raw=jobs.weights[v]*(p[v]-t)+(left[j]+right[j] if cs else 0)
            if v in prepaid or (cs or leaves) and purchase<raw:out.append(purchase);hcuts[v]=j
            else:out.append(raw)
        ops['states']+=len(out)
        return out

    def small(v):
        path.append(p[v]);cs=jobs.child[v]
        la,a=small(cs[0]) if cs else (0,[])
        lb,b=small(cs[1]) if cs else (0,[])
        events=merged(a,b);ops['bins']+=len(a)+len(b)
        slope=jobs.weights[v]+la+lb
        if v in prepaid:
            path.pop();hcuts[v]=len(path)-1
            return 0,[]
        if cs or leaves:
            moment=sum(m for _,_,m in events)
            mass=sum(d for _,d,_ in events)
            quote=price if tariffs is None else tariffs[v]
            y=(slope+mass)*p[v]-moment-quote
            if y>0:
                offset=0;old_moment=0;d=slope
                while offset<len(events):
                    _,new_d,new_m=events[offset]
                    if d*new_m-old_moment*new_d>y*new_d:break
                    d+=new_d;old_moment+=new_m;offset+=1
                require(d>0,"unreachable native price threshold")
                numer=y+old_moment;lo=0;hi=len(path)
                while lo<hi:
                    mid=(lo+hi)//2;ops['probes']+=1
                    if d*path[mid]<numer:lo=mid+1
                    else:hi=mid
                require(lo<len(path),"native purchase outside ancestor grid")
                hcuts[v]=lo-1;slope=0
                if offset<len(events) and events[offset][0]==lo:
                    _,extra_d,extra_m=events[offset];d+=extra_d;numer+=extra_m;offset+=1
                events=[(lo,d,numer),*events[offset:]]
        path.pop()
        if events and events[-1][0]>=len(path):events.pop()
        return slope,events

    result=fixed
    for root in roots:
        if compact:small(root)
        else:result+=explicit(root)[0]
    retained=set()
    stack=[(r,1,0) for r in roots]
    while stack:
        v,depth,anchor=stack.pop()
        if anchor<=hcuts[v]:
            if v not in prepaid:retained.add(v)
            anchor=depth
        stack.extend((c,depth+1,anchor) for c in jobs.child[v])
    value=jobs.cost(retained|prepaid)
    if not compact:
        bill=price*len(retained) if tariffs is None else sum(tariffs[v] for v in retained)
        restored=value+bill
        if isinstance(result,Rational) and isinstance(restored,Rational):
            require(result==restored,"incorrect exact native price optimum")
        else:
            require(abs(result-restored)<=1e-8*max(1,abs(result)),"incorrect explicit priced root")
    return value,retained,ops
