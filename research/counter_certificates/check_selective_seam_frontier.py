"""Compare one-shot chronological seam schedules against exhaustive independent forward witnesses."""

from itertools import combinations
import json
from math import inf
from random import Random

from rank_page_cover import split_size
from selective_seam_frontier import CoarseRadix,Laminar,even_checkpoint_bound,unit_plan


def nodes(n):
    out=[]
    def go(a,b):
        out.append((a,b))
        if b>a+1:
            m=a+split_size(b-a)
            go(a,m)
            go(m,b)
    go(0,n)
    return out


def runs(selected):
    out=[]
    for p in sorted(selected):
        if out and out[-1][1]==p:
            out[-1]=(out[-1][0],p+1)
        else:
            out.append((p,p+1))
    return out


def all_actions(model):
    choices=[('raw',i,i+1) for i in range(model.n)]
    choices.extend(('seam',a,b) for a,b in model.seams)
    choices.extend(('summary',a,b) for a,b in model.summaries)
    # Origin-sorted arcs ensure a head state is available before any forward use.
    choices.sort(key=lambda x:(x[1],x[2]))
    for bits in range(1<<len(choices)):
        yield [v for j,v in enumerate(choices) if bits>>j&1]


def enumerate_bounds(model,initial_full):
    table={}
    for actions in all_actions(model):
        states={0}
        full={0} if initial_full else set()
        required=[]
        coverage=set()
        for op,a,b in actions:
            if a not in states:
                break
            if op=='raw':
                if a not in full:
                    required.append(('body',a,a));full.add(a)
                full.add(b)
                coverage.add(a)
            elif op=='summary':
                coverage.update(range(a,b))
            states.add(b)
        else:
            for need in (0,1,2):
                if need and model.n not in states:
                    continue
                extra=[('body',model.n,model.n)] if need==2 and model.n not in full else []
                cost=model.price(actions+required+extra,coverage,exit_state=need,initial_full=initial_full)
                for k in range(len(coverage)+1):
                    for target in combinations(sorted(coverage),k):
                        key=target,need
                        table[key]=min(table.get(key,inf),cost)
    return table


def price_cases():
    rng=Random(45571)
    count=0
    for n in range(1,6):
        cells=nodes(n)
        for _ in range(4):
            ss=rng.sample(cells,min(len(cells),3))
            yy=rng.sample(cells,min(len(cells),2))
            model=Laminar([rng.randrange(1,8) for i in range(n)],[rng.randrange(6) for i in range(n+1)],
                          {node:rng.randrange(1,8) for node in ss},{node:rng.randrange(1,8) for node in yy},
                          raw_marginal={v:rng.randrange(4) for v in cells})
            for full in (True,False):
                truth=enumerate_bounds(model,full)
                for (target,end),cost in truth.items():
                    p=model.plan(target,exit_state=end,initial_full=full)
                    assert p.cost==cost, (n,full,target,end,cost,p.cost,p.witness(),model.seams,model.summaries)
                    assert model.price(p.witness(),target,exit_state=end,initial_full=full)==cost
                    count+=1
    return count


def units():
    query_count=0
    extremes={}
    for n in range(1,13):
        cells=nodes(n)
        lib={v:1 for v in cells}
        model=Laminar([1]*n,[0]*(n+1),lib)
        for mask in range(1<<n):
            selected={i for i in range(n) if mask>>i&1}
            intervals=runs(selected)
            k,jumps=unit_plan(intervals)
            actions=[('raw',p,p+1) for p in selected]+[('seam',a,b) for a,b in jumps]
            # This unit model makes the relevant boundary body available at zero price.
            actions.extend(('body',a,a) for a,b in intervals if a)
            assert model.price(actions,selected)==len(jumps)+k
            optimum=model.plan(selected)
            assert optimum.cost==k+len(jumps)
            if n==12:
                key=k,len(intervals)
                extremes[key]=max(extremes.get(key,0),len(jumps))
            query_count+=1
    return query_count,[(k,q,v) for (k,q),v in sorted(extremes.items())]


def free_endpoints():
    cases=0
    for n in range(1,11):
        for s in range(n):
            for q in range(1,n+1):
                best=inf
                for chosen in combinations(range(1,n),s):
                    stops=(0,*chosen,n)
                    spans=sorted((b-a for a,b in zip(stops,stops[1:])),reverse=True)
                    best=min(best,sum(spans[:q]))
                assert best==even_checkpoint_bound(n,s,q)
                cases+=1
    return cases


def radix():
    tested=0
    rng=Random(81379)
    for n in range(2,31):
        for limit in (1,2,4,n):
            if limit>n:
                continue
            for stored in (0,1,4,12,n,2*n):
                for radix in (2,3,7):
                    archive=CoarseRadix(n,stored,limit,radix)
                    for _ in range(4):
                        ask=runs(rng.sample(range(n),rng.randrange(1,limit+1)))
                        actual,seams=archive.serve(ask)
                        needed={p for a,b in ask for p in range(a,b)}
                        replay={p for a,b in actual for p in range(a,b)}
                        assert needed<=replay and set(seams)<=archive.library
                        known={0}
                        for a,b in sorted(set(seams)|{(p,p+1) for p in replay}):
                            assert a in known
                            known.add(b)
                        if archive.grid:
                            width=max(b-a for a,b in zip(archive.grid,archive.grid[1:]))
                            assert len(replay)<=len(needed)+len(ask)*(width-1)
                        tested+=1
    return tested


if __name__=='__main__':
    tests,extremes=units()
    print(json.dumps(dict(native_laminar_targets=tests,weighted_optional_state_and_summary=price_cases(),
                          exact_endpoint_minimax=free_endpoints(),sparse_radix_plans=radix(),
                          maximum_extra_at_12=extremes),sort_keys=True))
