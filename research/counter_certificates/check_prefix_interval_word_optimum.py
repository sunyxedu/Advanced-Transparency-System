"""Audit literal interval moment storage with shared raw probes by enumerating native ± edge representations."""

import argparse
from bisect import bisect_right
from itertools import combinations,product
import json
from pathlib import Path
from random import Random

from prefix_moment_archive import G,P,stride


def anchors(queries):
    """One causal prefix schedule per degree. Endpoint zero is free."""
    bounds={}
    for n,r,g in queries:
        assert n>=0 and r>=0 and g>=0
        for j in range(r):
            a=max(0,n-g);bounds[j,n]=max(a,bounds.get((j,n),0))
    result={}
    for (j,n),a in sorted(bounds.items()):
        saved=result.setdefault(j,[])
        if (saved[-1] if saved else 0)<a:saved.append(n)
    return result


def replay(saved,n,r):
    earliest=n
    for j in range(r):
        cells=saved.get(j,());k=bisect_right(cells,n)
        earliest=min(earliest,cells[k-1] if k else 0)
    return n-earliest


def feasible_raw_sets(N,available,n,*,later_cells,later_raw):
    accepted=0;horizon=N if later_raw else n
    for mask in range(1<<horizon):
        groups=list(range(N+1))
        def root(a):
            while groups[a]!=a:a=groups[a]
            return a
        def join(a,b):groups[root(a)]=root(b)
        for a,b in available:
            if later_cells or b<=n:join(a,b)
        for i in range(horizon):
            if mask>>i&1:join(i,i+1)
        if root(0)==root(n):accepted|=1<<mask
    return accepted


def ordered_costs(N,degree,*,later_cells=False,later_raw=False):
    """For all arbitrary same-degree interval placements, record their best simultaneous per-query raw counts."""
    intervals=list(combinations(range(N+1),2));choices=[]
    for mask in range(1<<len(intervals)):
        group=[v for i,v in enumerate(intervals) if mask>>i&1]
        choices.append((len(group),tuple(feasible_raw_sets(N,group,n,later_cells=later_cells,later_raw=later_raw)
                                         for n in range(1,N+1))))
    cardinality=[sum(1<<m for m in range(1<<N) if m.bit_count()==k) for k in range(N+1)]
    result={}
    for layout in product(choices,repeat=degree):
        costs=[];stored=sum(v[0] for v in layout)
        for i in range(N):
            shared=(1<<(1<<N))-1
            for _,candidate in layout:
                shared&=candidate[i]
                costs.append(next(k for k,support in enumerate(cardinality) if shared&support))
        key=tuple(costs);result[key]=min(result.get(key,stored),stored)
    return result,len(choices)**degree


def exact(N,degree):
    linear,configurations=ordered_costs(N,degree)
    retro,_=ordered_costs(N,degree,later_cells=True)
    pairs=[(n,r) for n in range(1,N+1) for r in range(1,degree+1)]
    checked=0
    for quotas in product(*(range(n+1) for n,r in pairs)):
        q=[(*x,g) for x,g in zip(pairs,quotas)]
        proposed=anchors(q);expected=sum(map(len,proposed.values()))
        assert all(replay(proposed,n,r)<=g for n,r,g in q)
        for options in (linear,retro):
            oracle=min(store for counts,store in options.items() if all(a<=g for a,g in zip(counts,quotas)))
            assert oracle==expected,(N,degree,quotas,oracle,expected)
        checked+=1
    return dict(rows=N,degrees=degree,placements_per_model=configurations,attainable_raw_vectors=len(linear),
                retrospective_raw_vectors=len(retro),all_varying_shared_query_budgets=checked)


def counterexamples():
    q=[(2,1,1),(4,1,1)];assert anchors(q)=={0:[2,4]}
    available=[(0,3)]
    assert all(feasible_raw_sets(4,available,n,later_cells=True,later_raw=True)&
               sum(1<<m for m in range(16) if m.bit_count()<=1) for n in (2,4))
    assert not feasible_raw_sets(4,available,2,later_cells=True,later_raw=False)&sum(1<<m for m in range(4) if m.bit_count()<=1)
    # One old total and one raw word recover two frequencies if equal-degree isolation is dropped.
    assert sum(map(len,anchors([(2,2,1)]).values()))==2
    for a,b in product((0,1,7,P-1),repeat=2):
        total=(a+b)%P
        assert (total+(G-1)*b)%P==(a+G*b)%P
    # Lack of causal demand notice: first pin 3 alone selects 3, adding an older pin 2
    # then takes a second anchor. Knowing both in chronological order, anchor 2 covers both.
    assert anchors([(3,1,1)])=={0:[3]} and anchors([(3,1,1),(2,1,1)])=={0:[2]}
    return dict(mixed_degree_words=1,native_degree_words=2,future_raw_words_cache=1,causal_cache_words=2)


def schedule(report):
    d=json.loads(report.read_text());N=d['records'];R=d['max_degree'];profile=d['profile'];rng=Random(235778)
    queries=[(N,R),*((rng.randrange(N+1),rng.randrange(R+1)) for _ in range(320))]
    for k in range(R.bit_length()):
        w=stride(k,profile)
        for n in (w,2*w-1,2*w,3*w-1,3*w,N-1):
            if 0<=n<=N:queries.append((n,min(R,(2<<k)-1)))
    assert len(queries)==d['verified_queries_per_method_run']
    result={}
    for mode in ('same_kernel_eager','paced','paced_matched','uniform_eager_cap'):
        qs=[]
        for n,r in queries:
            w=stride(r.bit_length()-1,profile) if r else 1
            if mode=='uniform_eager_cap':g=min(n,w-1) if r else 0
            elif not r:g=0
            else:
                width=max(1,w//2) if mode=='paced_matched' else w
                lag=mode=='paced' or mode=='paced_matched' and w>1
                g=n-max(0,n//width-int(lag))*width
            qs.append((n,r,g))
        a=anchors(qs);used=[replay(a,n,r) for n,r,g in qs];assert all(v<=q[2] for v,q in zip(used,qs))
        data=dict(workload_minimum_cached_words=sum(map(len,a.values())),actual_tail_sum_under_greedy_tie=sum(used),budgeted_raw_sum=sum(g for _,_,g in qs))
        if mode!='uniform_eager_cap':
            measured=d['results'][mode][0]
            assert measured['total_raw_tail_words']==data['budgeted_raw_sum']
            data['general_publisher_archived_words']=measured['archived_words']
        result[mode]=data
    general=sum(min(1<<k,R-((1<<k)-1))*(N//stride(k,profile)) for k in range(R.bit_length()))
    assert general==d['results']['same_kernel_eager'][0]['archived_words']
    return dict(records=N,degree=R,queries=len(queries),all_prefix_all_rank_eager_envelope_minimum=general,schedules=result)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--results',type=Path,default=Path('tmp/paced-moments-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(dict(exhaustive=[exact(3,2),exact(2,3),exact(4,1)],separations=counterexamples(),
                          actual={c:schedule(a.results/(c+'-final.json')) for c in ('go49152','sabre8192')}),sort_keys=True))
