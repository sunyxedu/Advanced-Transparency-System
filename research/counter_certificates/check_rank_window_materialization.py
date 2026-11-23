"""Check historical rank-window allocations against exact original native sibling coordinates."""

import json
from pathlib import Path
from random import Random
from itertools import combinations
from rank_window_materialization import fixed_groups,opening_words
from original_anchor_projection import checked_span


def check(n,points,k,random_checks=False):
    groups=fixed_groups(n,points,k)
    assert sum(g[2] is not None for g in groups)<=k
    assert [j for a,b,_ in groups for j in range(a,b)]==list(range(len(points)))
    for a,b,s in groups:
        if s:
            checked_span(n,s)
            assert s[0]<=points[a]<=points[b-1]<sum(s)
    if not random_checks:return
    u=len(points);rng=Random(37+n+k);d=u-k
    for _ in range(15):
        a=rng.randrange(u);b=rng.randrange(a+1,u+1);w=b-a
        missing=opening_words(n,points,groups,range(a,b))
        if not d:assert not missing
        if 8*k>7*u and d>0:
            paired=sum(j-i==2 and a<j and b>i for i,j,_ in groups)
            assert paired<=2+4*w*d/u
            assert len(missing)<=paired*2*(n.bit_length()-(u.bit_length()-4))


def main():
    small=0
    for n in range(1,11):
        for u in range(1,n+1):
            for pts in combinations(range(n),u):
                for k in range(u+1):
                    check(n,pts,k);small+=1
    rng=Random(395)
    for _ in range(120):
        n=rng.randrange(257,4000);u=rng.randrange(4,180);pts=sorted(rng.sample(range(n),u))
        for k in (0,u//3,u-1,u-max(1,u//12),u):check(n,pts,k,True)
    scales=[]
    for h in range(4,11,2):
        u=1<<h;n=u*u;d=w=1<<(h//2);k=u-d
        pts=tuple(i*u+(u//2) for i in range(u))
        groups=fixed_groups(n,pts,k)
        peak=max(len(opening_words(n,pts,groups,range(a,a+w))) for a in range(u-w+1))
        guarded={lo//u for _,_,s in groups if s for lo,size in (s,) if size<=u and lo//u==(lo+size-1)//u}
        scattered=[i for i in range(u) if i not in guarded][:w]
        arbitrary=len(opening_words(n,pts,groups,scattered))
        assert arbitrary>=len(scattered)*h
        scales.append(dict(n=n,u=u,k=k,w=w,worst_contiguous=peak,scattered=arbitrary,
                           universal_scattered_lower=h*min(w,d)))
    dest=Path('tmp/original-anchor-projection-2026-11-23');dest.mkdir(parents=True,exist_ok=True)
    (dest/'rank-window-scales.json').write_text(json.dumps(scales,indent=2)+'\n')
    print(small,'fixed allocations; contiguous/scattered',[(r['worst_contiguous'],r['scattered']) for r in scales])


if __name__=='__main__':main()
