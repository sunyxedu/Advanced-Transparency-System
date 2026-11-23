"""Exhaust zero-error common broadcasts against actual overlapping corrupted observations, including trusted old rows."""

from functools import lru_cache
from itertools import combinations,product
import json
from random import Random


def observations(x,p,boot,s,t,*,specific=None):
    """Enumerate actual received words. Erasures are marked and erroneous positions are hidden."""
    ids=range(boot,len(x))
    erased=(tuple(specific),) if specific is not None else (v for k in range(min(s,len(ids))+1) for v in combinations(ids,k))
    for absent in erased:
        remaining=sorted(set(ids)-set(absent))
        provisional=list(x)
        for i in absent:provisional[i]=p
        for k in range(min(t,len(remaining))+1):
            for unknown in combinations(remaining,k):
                replacements=(tuple(v for v in range(p) if v!=x[i]) for i in unknown)
                for chosen in product(*replacements):
                    row=provisional.copy()
                    for i,v in zip(unknown,chosen):row[i]=v
                    yield tuple(row)


def components(mask,N):
    intervals=[];i=0
    while i<N:
        if not mask>>i&1:i+=1;continue
        a=i
        while i<N and mask>>i&1:i+=1
        intervals.append((a,i))
    return intervals


def finite(N,p,g):
    sources=list(product(range(p),repeat=N));supports=[sum(1<<i for i,v in enumerate(x) if v) for x in sources]
    q=pow(g,-1,p);pascal=[]
    for i in range(N):
        line=[1]+[(pascal[-1][k-1]+pow(q,k,p)*pascal[-1][k])%p for k in range(1,i)]+([1] if i else [])
        pascal.append(line)
    def ordinary(mask,x):
        return tuple(sum(v*pow(g,i*j,p) for i,v in enumerate(x[:b]))%p for a,b in components(mask,N) for j in range(b-a))
    def encoded(mask,x):
        return tuple(sum(a*b for a,b in zip(x,row))%p for j,row in enumerate(pascal) if mask>>j&1)
    codes={}
    for u in range(1<<N):
        clique=sum(1<<i for i,m in enumerate(supports) if m and not m&~u)
        kernels=[]
        for encoder in (ordinary,encoded):
            colors=[encoder(u,x) for x in sources];assert len(set(colors))==p**u.bit_count()
            zero=tuple(0 for _ in colors[0])
            kernels.append(sum(1<<i for i,y in enumerate(colors) if i and y==zero))
        codes[u]=clique,kernels
    effects={}
    def confusion(n,b,s,t):
        zero=set(observations((0,)*n,p,b,s,t))
        prefixes={x for x in product(range(p),repeat=n) if any(x) and any(o in zero for o in observations(x,p,b,s,t))}
        return sum(1<<j for j,x in enumerate(sources) if x[:n] in prefixes)
    options=[]
    for n in range(1,N+1):
        here=[]
        for b in range(n+1):
            for s in range(n-b+1):
                for t in range(n-b-s+1):
                    key=(n,b,s,t);r=min(n-b,s+2*t)
                    effects[key]=((1<<n)-(1<<(n-r)),confusion(*key))
                    here.append(key)
        options.append(here)
    def check(family):
        incidence=edges=0
        for k in family:
            a,b=effects[k];incidence|=a;edges|=b
        clique,kernels=codes[incidence]
        # The observation graph is unchanged after a simultaneous additive source translation.
        # Each nonzero difference within a fixed outside-U fibre must therefore be an edge.
        assert not clique&~edges
        # Every code fibre is an independent set in that same actual observation graph.
        assert not any(kernel&edges for kernel in kernels)
    count=0
    for family in product(*options):check(family);count+=1
    rng=Random(99601)
    pool=[v for opt in options for v in opt]
    for _ in range(200):check(rng.choices(pool,k=2*N+1));count+=1
    return dict(field=p,source_words=N,all_source_vectors=len(sources),actual_receiver_types=len(effects),checked_demand_families=count,
                certified_clique_and_both_optimal_colorings=True)


def graph(sources,p,readers):
    adj=[0]*len(sources)
    for n,s,t,hint,specific in readers:
        buckets={}
        for i,x in enumerate(sources):
            for obs in observations(x[:n],p,0,s,t,specific=specific):
                row=buckets.setdefault((hint(x),obs),{})
                row[x[:n]]=row.get(x[:n],0)|(1<<i)
        for row in buckets.values():
            group=sum(row.values())
            for mask in row.values():
                remaining=mask
                while remaining:
                    bit=remaining&-remaining;j=bit.bit_length()-1;adj[j]|=group^mask;remaining-=bit
    return adj


def coloring_number(adj):
    """Exact arbitrary-function optimization by covering a small source alphabet with independent colour classes."""
    m=len(adj);independent=[True]*(1<<m)
    for mask in range(1,1<<m):
        bit=mask&-mask;i=bit.bit_length()-1;rest=mask^bit
        independent[mask]=independent[rest] and not bool(adj[i]&rest)
    choices=[[] for _ in adj]
    for mask in range(1,1<<m):
        if independent[mask]:
            for i in range(m):
                if mask>>i&1:choices[i].append(mask)
    @lru_cache(None)
    def cover(remaining):
        if not remaining:return 0
        i=(remaining&-remaining).bit_length()-1
        return 1+min(cover(remaining^subset) for subset in choices[i] if subset&remaining==subset)
    return cover((1<<m)-1)


def exceptions():
    src=list(product(range(2),repeat=2));empty=lambda x:0;initial=lambda x:x[0];parity=lambda x:x[0]^x[1]
    def test(a,b,spec=None):
        return coloring_number(graph(src,2,[(1,1,0,a,spec),(2,1,0,b,spec)]))
    no=test(empty,empty);one=test(initial,initial);private=test(initial,parity);fixed=test(empty,empty,(0,))
    assert (no,one,private,fixed)==(4,2,1,2)
    small=coloring_number(graph(list(product(range(2),repeat=4)),2,[(4,0,1,empty,None)]))
    assert small==8
    return dict(binary_prefix_1_2_uninformed_colors=no,shared_bootstrap_bit_colors=one,distinct_per_receiver_hint_colors=private,
                only_position_zero_missing_colors=fixed,binary_n4_one_unlocated_error_actual_colors=small)


if __name__=='__main__':
    print(json.dumps(dict(independent=[finite(n,5,2) for n in (2,3,4)],nonlinear_exact=exceptions()),sort_keys=True))
