"""Verify physical cost spectra, arbitrary nonlinear adaptive advice, and native-cover decoding."""

from collections import Counter
from functools import lru_cache
from itertools import product
from math import ceil,log2
from pathlib import Path
from random import Random
import json

from first_reader_parity import Tariff,Code,cover,hamming_basis,volume
from rank_page_cover import split_size


AREA=Path('tmp/first-reader-parity-2026-11-23')


def native_options(weights,held,a,n,h):
    # Enumerate every actual recursive opening, including zero raw leaves; keep minimum price for each real raw subset.
    candidates={0:0 if (a,n) in held else h}
    if n==1:candidates[1<<a]=weights[a]
    else:
        k=split_size(n)
        for x,p in native_options(weights,held,a,k,h).items():
            for y,q in native_options(weights,held,a+k,n-k,h).items():candidates[x|y]=min(candidates.get(x|y,10**12),p+q)
    return candidates


def adaptive_fibers(n,affordable):
    """Independently optimize unrestricted next probes and arbitrary (possibly nonlinear) advice labels on tiny cubes."""
    N=1<<n;full=(1<<N)-1;side=[sum(1<<x for x in range(N) if x>>i&1) for i in range(n)]
    parities=[sum(1<<x for x in range(N) if (x&a).bit_count()&1) for a in range(N)]
    @lru_cache(None)
    def decide(fiber,known,ones):
        if fiber&ones in (0,fiber):return True
        for i,mask in enumerate(side):
            read=known|(1<<i)
            if read!=known and affordable[read] and decide(fiber&mask,read,ones) and decide(fiber&~mask,read,ones):return True
        return False
    good=[A for A in range(1,1<<N) if all(decide(A,0,s) for s in parities)]
    assert max(x.bit_count() for x in good)<=sum(affordable)
    @lru_cache(None)
    def minimum(left):
        if not left:return 0
        return 1+min(minimum(left^A) for A in good if A&left==A and A&(left&-left))
    return minimum(full)


def test():
    rng=Random(9162);positions=sets=queries=nonlinear=0
    for n in range(2,9):
        for j in range(9):
            weights=[rng.randrange(0,80) for _ in range(n)];held={(0,1)} if j%2 else set()
            m=n if j!=2 else n-1;tariff=Tariff(weights,m,digest_bytes=32,held=held)
            actual=native_options(weights,held,0,n,32);prices=[]
            for mask in range(1<<m):
                p,u=tariff.plan(mask);expected=min((q for A,q in actual.items() if A&mask==mask),default=0) if mask else 0
                assert p==expected and u&mask==mask;prices.append(p);positions+=1
            assert tariff.histogram()==Counter(prices)
            for cap in quantiles(prices):
                feasible=[p<=cap for p in prices];vectors=cover(feasible);c=Code(m,vectors,prices)
                assert (1<<len(vectors))*sum(feasible)>=1<<m
                assert len(vectors)<=min(m,ceil(m-log2(sum(feasible))+log2(m+1))+1)
                for a in range(1<<m):
                    e,_=c.correction(a);assert prices[e]<=cap
                    for _ in range(2):
                        x=rng.randrange(1<<m);assert c.result(a,c.encode(x),x&e)==((a&x).bit_count()&1);queries+=1
                if m<=3:
                    labels=adaptive_fibers(m,feasible)
                    assert labels*sum(feasible)>=1<<m and labels<=1<<len(vectors);nonlinear+=1
                sets+=1
    for m in range(1,13):
        basis=hamming_basis(m);c=Code(m,basis,[x.bit_count() for x in range(1<<m)])
        assert len(basis)==m-(m+1).bit_length()+1
        assert max(c.correction(a)[0].bit_count() for a in range(1<<m))==1
        assert len(basis)==ceil(m-log2(volume(m,1)))
    return dict(physical_demand_masks=positions,native_cost_families=sets,nonlinear_optimal_partitions=nonlinear,
                checked_parities=queries,optimal_one_probe_widths=12)


def quantiles(prices):
    return set(sorted(prices)[min(len(prices)-1,k)] for k in (0,len(prices)//6,len(prices)//2,len(prices)-1))


def short_selectors():
    # Powers in F_16 paired with the ordinary nondegenerate four-bit dot product.
    def mul(x,y):
        z=0
        while y:
            if y&1:z^=x
            x<<=1;y>>=1
            if x&16:x^=0b10011
        return z
    tested=0
    for m in range(1,9):
        masks=[]
        for u in range(16):
            powers=[1]
            for _ in range(1,m):powers.append(mul(powers[-1],u))
            masks.extend(sum(((v&w).bit_count()%2)<<i for i,w in enumerate(powers)) for v in range(16))
        for d in range(1,1<<m):
            bias=sum((-1)**((d&q).bit_count()%2) for q in masks)
            assert 0<=bias<=16*(m-1);tested+=1
    return tested


if __name__=='__main__':
    out=test();out['small_bias_nontrivial_forms']=short_selectors()
    AREA.mkdir(exist_ok=True,parents=True);(AREA/'oracle.json').write_text(json.dumps(out,indent=2)+'\n');print(out)
