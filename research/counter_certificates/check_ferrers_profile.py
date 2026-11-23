"""Exhaustively check staircase coding, real query outputs and the difference between proven and merely asserted holes."""

from collections import Counter
from itertools import combinations,product
from math import comb
import json
from pathlib import Path
from random import Random

from ferrers_profile import Matrix,RMQ,posting,posting_read,audit_edits


ROOT=Path('tmp/ferrers-profile-2026-11-23')


def gaussian(n,r):
    values=[[1]]
    for width in range(1,n+1):
        old=values;values=[[1]]
        for k in range(1,width):
            shift=width-k;row=[0]*(k*shift+1)
            for j,a in enumerate(old[k]):row[j]+=a
            for j,a in enumerate(old[k-1]):row[j+shift]+=a
            values.append(row)
        values.append([1])
    return values[r]


def products(a,b):
    out=[0]*(len(a)+len(b)-1)
    for i,x in enumerate(a):
        for j,y in enumerate(b):out[i+j]+=x*y
    return out


def entropy():
    checks=0
    for n in range(11):
        for r in range(n+1):
            formula=Counter();per=Counter()
            for x in combinations(range(n),r):
                e=sum(x)-r*(r-1)//2;d=sum(p>=r for p in x);per[e,d]+=1
            for d in range(min(r,n-r)+1):
                for j,count in enumerate(products(gaussian(r,d),gaussian(n-r,d))):formula[j+d*d,d]+=count
            assert per==formula and [sum(c for (s,d),c in per.items() if s==j) for j in range(r*(n-r)+1)]==gaussian(n,r);checks+=1
    D=4;w=4;s=2;rows=[];seen=set();masks=list(combinations(range(D),D//2))
    for choices in product(masks,repeat=s):
        case=[set(range(s)) for _ in range(D)]
        for j,chosen in enumerate(choices):
            for i in chosen:case[i].remove(s-1-j);case[i].add(s+j)
        rows=[[0,*(1+p for p in sorted(row)),w+1] for row in case];f=Matrix.from_rows(w+2,rows)
        assert f.fanout==[D,*([D//2]*w),D] and f.energy==D*s*s//2
        assert all((r[0],r[-1],len(r))==(0,w+1,s+2) for r in rows)
        seen.add(f.payload()[1])
    assert len(seen)==comb(D,D//2)**s
    known=[[0,1,3,4],[0,2,3,4],[0,1,2,4],[0,1,2,4]]
    swapped=[known[1],known[0],*known[2:]]
    one=Matrix.from_rows(5,known);two=Matrix.from_rows(5,swapped)
    assert [(r[0],r[-1],len(r)) for r in known]==[(r[0],r[-1],len(r)) for r in swapped]
    assert (one.degrees,one.fanout,one.energy)==(two.degrees,two.fanout,two.energy) and all(a[1]==b[1] for a,b in zip(one.corrections,two.corrections,strict=True))
    try:audit_edits(5,one.degrees,one.fanout,two.corrections,lambda i,p:p in one.window(i,0,5))
    except ValueError:pass
    else:raise AssertionError('accepted wrong holes with exactly the same original margins and moment')
    return dict(gaussian_and_durfee=checks,identical_margins_matrices=len(seen),false_hole_rejected=True)


def many_ranges():
    rng=Random(9162);checks=0
    for n in (17,127,1024,2049,16384):
        ranks=list(range(n));rng.shuffle(ranks);oracle=RMQ(ranks)
        for _ in range(300):
            lo=rng.randrange(n);hi=rng.randrange(lo+1,n+1);d=rng.randrange(n+1)
            assert oracle.at(lo,hi)==min(range(lo,hi),key=ranks.__getitem__)
            selected=[i for i in range(lo,hi) if ranks[i]<d]
            assert oracle.last(lo,hi,d)==(selected[-1] if selected else None)
            assert list(oracle.report(lo,hi,d))==selected
            checks+=3
    return checks


def test():
    cases=calls=0
    for m,D in ((0,2),(3,3),(6,2),(4,3)):
        for pattern in range(1<<(m*D)):
            rows=[tuple(p for p in range(m) if pattern>>(m*i+p)&1) for i in range(D)];x=Matrix.from_rows(m,rows);y=Matrix.decode(m,x.degrees,x.payload())
            assert x.energy==sum(b+sum(a)+sum(c) for a,c in x.corrections for b in (len(a),)) and sum(len(h)**2 for h,a in x.corrections)<=x.energy
            for bounds in (None,[(r[0],r[-1]) if r else (-1,-1) for r in rows]):
                assert posting_read(m,x.degrees,bounds,posting(rows,m,bounds=bounds is not None))==rows
            for i,row in enumerate(rows):
                for lo in range(m+1):
                    for hi in range(lo,m+1):
                        selected=tuple(j for j in row if lo<=j<hi)
                        assert y.window(i,lo,hi)==selected and y.window(i,lo,hi,True)==selected[-1:];calls+=2
            audit_edits(m,x.degrees,x.fanout,x.corrections,lambda i,p:p in rows[i]);cases+=1
    return dict(small_histories=cases,complete_and_latest_windows=calls,larger_rmq_checks=many_ranges(),**entropy())


if __name__=='__main__':
    out=test();ROOT.mkdir(exist_ok=True,parents=True);(ROOT/'oracle.json').write_text(json.dumps(out,indent=2)+'\n');print(out)
