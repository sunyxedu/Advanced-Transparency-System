"""Certify whether one ordered root can attain several compression-tariff minima at once."""

from functools import lru_cache
from itertools import combinations

import compact_layout_menu as cover
import weighted_graft_menu as compiler


def interval_optimum(heights,thresholds,cost=2,*,witness=False,offset=0):
    """Exact sum of threshold penalties over all ordered bracketings, optionally with a witness."""
    n=len(heights)
    assert n>0 and thresholds
    upper=max(max(heights),max(thresholds)+cost-1)+cost*(n-1).bit_length()
    infinity=(n+1)*(len(thresholds)*cost+1)
    weight=[sum(min(cost,max(0,h-t)) for t in thresholds) for h in range(upper+1)]
    table={}
    for i,h in enumerate(heights):
        table[i,i+1]=[infinity if s<h else 0 for s in range(upper+1)]
    for length in range(2,n+1):
        for a in range(n+1-length):
            e=a+length
            row=[infinity]*(upper+1)
            splits=[(table[a,b],table[b,e]) for b in range(a+1,e)]
            for s in range(cost,upper+1):
                j=s-cost
                row[s]=min(row[s-1],weight[s]+min(x[j]+y[j] for x,y in splits))
            table[a,e]=row
    together=table[0,n][upper]
    if not witness:
        return together,None
    def recover(a,e,s):
        if a+1==e:
            return compiler.Shape(offset+a,offset+e,heights[a])
        row=table[a,e]
        while s and row[s-1]==row[s]:
            s-=1
        for b in range(a+1,e):
            if row[s]==weight[s]+table[a,b][s-cost]+table[b,e][s-cost]:
                older,younger=recover(a,b,s-cost),recover(b,e,s-cost)
                return compiler.Shape(older.start,younger.stop,max(older.height,younger.height)+cost,(older,younger))
        raise AssertionError("missing optimal alphabetic split")
    return together,recover(0,n,upper)


@lru_cache(maxsize=4096)
def interval_conflict(heights,thresholds,cost=2):
    """Compare a sum optimum with the sum of independent single-threshold lower bounds."""
    if len(heights)<2 or len(thresholds)<2:
        return False
    separate=sum(compiler.tree_for_threshold(heights,t,cost)[1] for t in thresholds)
    together,_=interval_optimum(heights,thresholds,cost)
    assert together>=separate
    return together>separate


def barrier_runs(heights,thresholds):
    start=0
    for i,h in enumerate(heights):
        if h>=max(thresholds):
            if start<i:
                yield start,i
            start=i+1
    if start<len(heights):
        yield start,len(heights)


def find_conflict(heights,thresholds,run_limit):
    """A conflicting run bounded by tall keys suffices even if the rest of a true directory is hidden."""
    intervals=sorted(barrier_runs(heights,thresholds),key=lambda p:p[1]-p[0])
    for a,b in intervals:
        if b-a>run_limit:
            break
        if b-a>=3 and interval_conflict(tuple(heights[a:b]),tuple(sorted(thresholds))):
            return a,b
    return None


def incompatibility(heights,base,prices,population,*,run_limit):
    active=cover.active_ranges(base,prices,population)
    ends=sorted({1,population+1,*(p for lo,hi in active if lo<=hi for p in (lo,hi+1))})
    singleton={}
    for k in ends[:-1]:
        possible=[j for j,(lo,hi) in enumerate(active) if lo<=k<=hi]
        if len(possible)==1:
            singleton.setdefault(possible[0],k)
    edges={}
    for a,b in combinations(singleton,2):
        stop=find_conflict(heights,(a,b),run_limit)
        if stop is not None:
            edges[tuple(sorted((a,b)))]=stop
    # Find a clique of proven incompatible thresholds. A weak search can only lower the certificate.
    adjacent={a:set() for a in singleton}
    for a,b in edges:
        adjacent[a].add(b)
        adjacent[b].add(a)
    best=[]
    def extend(clique,candidates):
        nonlocal best
        if len(clique)>len(best):
            best=clique
        for i,a in enumerate(candidates):
            if len(clique)+len(candidates)-i<=len(best):
                break
            extend([*clique,a],[b for b in candidates[i+1:] if b in adjacent[a]])
    extend([],sorted(singleton,key=lambda a:-len(adjacent[a])))
    return dict(thresholds_with_forced_batch=singleton,edges=len(edges),minimum_roots_at_least=len(best),
                clique=best,source_intervals=[(a,b,*edges[tuple(sorted((a,b)))]) for a,b in combinations(best,2)])


def exact_menu(heights,base,positions,cost=2):
    """Globally minimum count of arbitrary ordered roots supporting all worst-case positive batch optima."""
    if not heights:
        return (),{}
    _,minimum=compiler.fixed_menu(heights,cost)
    intervals=cover.active_ranges(base,minimum,positions)
    active=tuple(j for j,(lo,hi) in enumerate(intervals) if lo<=hi)

    @lru_cache(None)
    def feasible(chosen):
        if len(chosen)<=1:
            return True
        return all(not interval_conflict(tuple(heights[a:b]),chosen,cost)
                   for a,b in barrier_runs(heights,chosen))

    stack=[active]
    seen=set()
    families=[]
    while stack:
        group=stack.pop()
        if group in seen:
            continue
        seen.add(group)
        if feasible(group):
            families.append(group)
            continue
        core=list(group)
        for j in group:
            smaller=tuple(t for t in core if t!=j)
            if not feasible(smaller):
                core=list(smaller)
        for j in core:
            stack.append(tuple(t for t in group if t!=j))
    # Inclusion of one tight threshold certifies every k in its active interval.
    flags=[[int(t not in js) for t in range(len(minimum))] for js in families]
    keep,stats=cover.smallest(intervals,flags,[0]*len(minimum),positions)
    result=[]
    for i in keep:
        js=families[i]
        score,tree=interval_optimum(tuple(heights),js,cost,witness=True)
        assert score==sum(minimum[t] for t in js)
        assert all(compiler.excess(tree,t,cost)==minimum[t] for t in js)
        result.append(tree)
    return tuple(result),dict(stats,threshold_sets=len(seen),feasible_sets=len(families),
                              selected_thresholds=[families[i] for i in keep])
