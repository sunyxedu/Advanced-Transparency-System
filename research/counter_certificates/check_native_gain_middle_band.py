"""Compare exact one-word ranking with evenly spaced original layers on a legal versioned binary log."""

from math import ceil,log2
from pathlib import Path
from check_matched_vindex_pages import save_report
from native_point_cache_gain import Jobs


def reverse(i,h):
    r=0
    for _ in range(h):r=(r<<1)|(i&1);i>>=1
    return r


def level_work(h,levels):
    cut=[0,*levels,h]
    return sum((1<<(b-a))-1-(b-a) for a,b in zip(cut,cut[1:]))


def actual(h):
    D=1<<h;U=4*D;cells=[];height=[]
    def add(c,z):
        v=len(cells);cells.append(c);height.append(z);return v
    def first(z):
        if not z:return add((),0)
        return add((first(z-1),first(z-1)),z)
    def edit(v,z,x):
        if not z:return add((),0)
        l,r=cells[v]
        if x>>(z-1)&1:r=edit(r,z-1,x)
        else:l=edit(l,z-1,x)
        return add((l,r),z)
    root=first(h);roots=[]
    for t in range(D+U):
        root=edit(root,h,reverse(t%D,h))
        if t>=D:roots.append(root)
    jobs=Jobs(cells,roots,exact=True,weights=[int(z>0) for z in height])
    rho,work=jobs.factors(set());single=[p*w for p,w in zip(rho,work,strict=True)]
    # One authentic single-purchase cost for every immutable gate, with boundary lifetimes included.
    visits=[0]*len(cells)
    for r in roots:visits[r]+=1
    for u in reversed(range(len(cells))):
        for v in cells[u]:visits[v]+=visits[u]
    full=0
    for u,z in enumerate(height):
        if 0<z<h and visits[u]:
            size=1<<z
            assert single[u]*D==visits[u]*(D-size)*(size-1)
            if visits[u]==D//size:
                assert single[u]==D+1-size-D//size;full+=1
    selected={v for v,z in enumerate(height) if visits[v] and z in (h//3,2*h//3)}
    want=level_work(h,(h//3,2*h//3))
    assert jobs.cost(selected)==U*want
    order=sorted(range(len(height)),key=single.__getitem__,reverse=True)
    cached=set(order[:len(selected)])
    return dict(log_keys=h,dates=U,actual_initial_words=len(single),full_lifetimes=full,matched_words=len(selected),
                spaced_exact_mean=want,first_ranked_mean=float(jobs.cost(cached)/U))


def symbolic(h):
    D=1<<h;a=ceil(log2(h));U=4*D
    # Rank the levels by a genuine complete-lifetime candidate. Ignore partial versions only for this lower bound.
    ranked=sorted(range(1,h),key=lambda z:D+1-(1<<z)-(D>>z),reverse=True)
    k=a*U;count=0;cut=None
    for z in ranked:
        count+=U-(D>>z)+1
        if count>=k:cut=D+1-(1<<z)-(D>>z);break
    allowed=[z for z in ranked if D+1-(1<<z)-(D>>z)>=cut]
    lowest=min(allowed)
    return dict(log_keys=h,retained_initial_ranked=k,retained_spaced_upper=2*U+2*D,
                compulsory_initial_ranked_joins=(1<<max(0,lowest-1))-1,spaced_joins=level_work(h,(h//3,2*h//3)),
                least_eligible_level=lowest)


if __name__=='__main__':
    v=dict(exact=[actual(h) for h in (6,9)],symbolic=[symbolic(h) for h in (30,60,120,240)])
    save_report(Path('tmp/native-cache-marginals-2026-11-25/initial-middle.json'),v)
    print(v['exact'])
