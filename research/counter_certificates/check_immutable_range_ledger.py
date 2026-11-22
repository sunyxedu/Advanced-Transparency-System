"""Cross-check the exact certified interval tariff, bounded trees, and Wilber/SMAWK two-range optimizer."""

from itertools import product
from random import Random

from immutable_range_online import Additive, frame_weight, native_online_parents, online_parents
from prefix_compaction_cost import evaluate
from immutable_range_ledger import Frame, Tariff, Plan, bounded, price, blocks, unlimited
from immutable_range_lws import two_range_frontier, two_ranges


def synthetic(rows):
    return tuple(Frame(tuple((k,1) for k in groups)) for groups in rows)


def literal(frames,a,b):
    group = [len(f.groups) for f in frames[a:b]]
    g,d = sum(group),len({k for f in frames[a:b] for k,_ in f.groups})
    lists = sum(blocks(12+sum(73 if n==1 else 89 for _,n in f.groups)) for f in frames[a:b])
    return 3*(g-d)+2*d+4*max(d-1,0)+2*(d==0)+int(a==0)+lists+3*(b-a)


def brute(tariff,weights,maxdepth,required=()):
    n = tariff.epochs
    best = None
    for parents in product(*(range(t) for t in range(1,n+1))):
        if any(parents[t-1] for t in required):
            continue
        depths = Plan(parents,0).depths()
        if max(depths,default=0) > maxdepth:
            continue
        v = price(tariff,parents,weights)
        if best is None or best > v:
            best = v
    return best


def quadratic(tariff,q,required=()):
    n = tariff.epochs
    best = [0]*(n+1)
    first = 1
    for t in range(1,n+1):
        if t in required:
            first = t
        candidates = []
        for s in range(first,t+1):
            after = sum(tariff.interval(s,v)+2*q[v-1] for v in range(s+1,t+1))
            candidates.append(best[s-1]+tariff.interval(0,s)+q[s-1]+after)
        best[t] = min(candidates)
    return best[-1]


def native_phases(c,a,b,k):
    """Independent offline replay of the recursive Figure 9 schedule."""
    if k==1:
        return [a]*(b-a)
    parent=[]
    base=a
    while base<b:
        proposed=native_phases(c,base,b,k-1)
        used=0
        for t,i in enumerate(proposed,base+1):
            full=c.interval(a,t)+4
            used+=c.interval(i,t)+4
            if used>(k-1)*full:
                parent.append(a)
                base=t
                break
            parent.append(i)
        else:
            break
    return parent


def set_cost(frames,subset):
    if not subset:
        return 0
    keys={k for i in subset for k,_ in frames[i].groups}
    return sum(frame_weight(frames[i]) for i in subset)+3*len(keys)+6*(not keys)+(0 in subset)


def check():
    rng = Random(734193)
    cases = 0
    for n in (0,1,2,3,4,5,6,7,9,12,20,32):
        for repeat in range(10):
            fs = tuple(Frame(tuple((k,rng.randrange(1,9)) for k in rng.sample(range(7),rng.randrange(5)))) for _ in range(n))
            c = Tariff(fs)
            u={i for i in range(n) if rng.randrange(2)}
            v={i for i in range(n) if rng.randrange(2)}
            assert set_cost(fs,u)<=set_cost(fs,u|v)<=set_cost(fs,u)+set_cost(fs,v)
            q = tuple(rng.randrange(10) for _ in fs)
            for a in range(n+1):
                cur = 0
                for b in range(a,n+1):
                    if a < b:
                        expect = literal(fs,a,b)
                        assert c.interval(a,b)==c.edge(a,b)['blocks']==expect
                        assert set_cost(fs,range(a,b))==expect+4
                        w=c.fixed[b]-c.fixed[a]
                        assert 7*w<=8*expect and 4*expect<=7*w
                        assert expect >= (c.interval(a+1,b) if a+1<b else 0)
                        cur += expect
                    assert c.star(a,b)==cur
            mandatory = tuple(t for t in range(1,n+1) if rng.randrange(5)==0)
            fast = two_ranges(c,q,singletons=mandatory)
            assert fast.cost==quadratic(c,q,mandatory)
            assert all(fast.parents[t-1]==0 for t in mandatory)
            frontier=two_range_frontier(c)
            for k,point in frontier.items():
                assert sum(point.depths())==2*n-k and price(c,point.parents)==point.cost
            for uniform in (0,4,17):
                assert min(p.cost+uniform*(2*n-k) for k,p in frontier.items())==two_ranges(c,[uniform]*n).cost
            ordinary = two_ranges(c,q)
            ds = bounded(c,min(n+1,4),q)
            if n and repeat<2:
                add=bounded(Additive(c),min(4,n))
                for d,ap in add.items():
                    native=tuple(native_online_parents(fs,d))
                    evaluate((1,)*n,native,d)
                    assert native==tuple(native_phases(c,0,n,d))
                    if n<=6:
                        assert price(c,native)+4*n<=d*(brute(c,(0,)*n,d)+4*n)
                    online=tuple(online_parents(fs,d))
                    opt=ds[d]
                    assert price(c,online,q)<=2*d*opt.cost
                    assert price(c,online)<=2*d*price(c,ap.parents)
                    if n<=6:
                        assert price(c,ap.parents)<=2*brute(c,(0,)*n,d)
            if 2 in ds:
                assert ordinary.cost==ds[2].cost
            if n<=6:
                assert unlimited(c,q).cost==brute(c,q,n)
                assert unlimited(c).cost==price(c,tuple(range(n)))
                assert fast.cost==brute(c,q,2,mandatory)
                for d,p in ds.items():
                    assert p.cost==brute(c,q,d)
            cases += 1
    pair=Tariff(synthetic([[0],[1]]))
    assert pair.interval(0,2)-pair.interval(0,1)-pair.interval(1,2)==4
    for middle, last, sign in (((),(2,),-1),((1,),(0,),1)):
        c=Tariff(synthetic([(0,),middle,last]))
        delta=c.interval(0,2)+c.interval(1,3)-c.interval(0,3)-c.interval(1,2)
        assert delta*sign > 0
    # The unique best last child moves backwards on valid nonempty singleton groups.
    rows=[[0],[1],[0],[2],[1,3],[1],[2,3]]
    c=Tariff(synthetic(rows))
    def all_split(t,level):
        values=[]
        for s in range(1,t+1):
            left=Tariff(synthetic(rows[:s-1]))
            # Translate without turning original s into genesis in the right subproblem.
            right=min((sum(c.interval(s+a,s+b) for b,a in enumerate(ps,1))
                       for ps in product(*(range(i) for i in range(1,t-s+1)))
                       if max(Plan(ps,0).depths(),default=0)<level),default=0)
            values.append(bounded(left,level)[level].cost+c.interval(0,s)+right)
        return [i for i,v in enumerate(values,1) if v==min(values)]
    assert all_split(6,4)==[3] and all_split(7,4)==[1]
    print(f"passed {cases} randomized native tariffs and width-constrained schedule families")


if __name__=="__main__":
    check()
