"""Audit derandomized multi-owner routing against exhaustive small physical-cost forests."""

from itertools import combinations
import json
from random import Random

from rank_owner_rounding import OpeningModel, propose, round_routes


def certificate(model):
    unit,x,edges,prices = propose(model,precision=13)
    choice,rounds,cost = round_routes(model,unit,x)
    lo = model.dual(unit,edges,prices)
    assert model.value(choice) == cost and lo <= model.value(x,unit)
    return cost, -((-lo)//unit), any(v not in (0,unit) for v in x), rounds


def brute(model):
    minimum = None
    for mask in range(1 << len(model.tariffs)):
        x = tuple((mask>>i)&1 for i in range(len(model.tariffs)))
        if any(parent>=0 and x[v]>x[parent] for v,parent in enumerate(model.parents)):
            continue
        if any(v>=0 and value!=v for value,v in zip(x,model.fixed,strict=True)):
            continue
        if any(not any(x[v] for v in group) for group in model.groups):
            continue
        value=model.value(x)
        minimum=value if minimum is None else min(value,minimum)
    return minimum


def physical(rng):
    npos,ntrees = rng.randint(1,3),rng.randint(2,3)
    parents,trees,opened,hidden,fixed = [],[],[],[],[]
    owners = [[] for _ in range(npos)]
    for tid in range(ntrees):
        root=len(trees)
        parents.append(-1)
        trees.append(tid)
        opened.append(rng.randrange(8))
        hidden.append(rng.randrange(8))
        fixed.append(1 if rng.randrange(7)==0 else -1)
        for p in range(npos):
            if tid == 0 or rng.randrange(4):
                owners[p].append(len(trees))
                parents.append(root)
                trees.append(tid)
                opened.append(rng.randrange(6))
                hidden.append(rng.randrange(8))
                fixed.append(0 if tid and not rng.randrange(5) else -1)
    costs = [op-stop for op,stop in zip(opened,hidden,strict=True)]
    base = sum(h for h,par in zip(hidden,parents,strict=True) if par < 0)
    for index,parent in enumerate(parents):
        if parent>=0:
            costs[parent]+=hidden[index]
    return OpeningModel(tuple(costs),tuple(parents),tuple(trees),tuple(fixed),tuple(map(tuple,owners)),base)


def odd_cover():
    edges = tuple(combinations(range(3),2))
    costs,parents,trees = [],[],[]
    owners=[[] for _ in edges]
    for vertex in range(3):
        root=len(trees)
        costs.append(1)
        parents.append(-1)
        trees.append(vertex)
        for i,pair in enumerate(edges):
            if vertex in pair:
                owners[i].append(len(trees))
                costs.append(0)
                parents.append(root)
                trees.append(vertex)
    return OpeningModel(tuple(costs),tuple(parents),tuple(trees),(-1,)*len(trees),tuple(map(tuple,owners)),0)


def native():
    from check_rank_payload_cover import build_fixture
    import rank_envelope_batch as joint
    raw,tree,pins,nodes,refs,_,queries,claim = build_fixture(4,list(combinations(range(4),2)))
    results = []
    for tariff in (joint.Tariff(), joint.Tariff(0,1), joint.Tariff(1,11)):
        selected,opened,stats = joint.plan(nodes,queries,claim,pins,len(raw),tariff,rounded=True)
        _,_,exact = joint.plan(nodes,queries,claim,pins,len(raw),tariff)
        packet,_ = joint.encode(tree.at(len(raw)),nodes,queries,claim,pins,raw,tariff,
                                choice=(selected,opened))
        answers,actual = joint.read(len(raw),refs,queries,pins,packet)
        score = (actual["bytes"]-actual["table_bytes"])*tariff.byte + actual["hashes"]*tariff.hash
        assert stats["certified_lower"] <= exact["score"] <= stats["score"] == score
        for key, requests in queries.items():
            for size,lo,hi,last in requests:
                assert answers[key,size,lo,hi,last] == tuple((p,raw[p]) for p in claim[key])
        results.append(dict(lower=stats["certified_lower"],actual=score,optimum=exact["score"]))
    return results


def native_bulk():
    from check_rank_payload_cover import build_fixture
    import rank_envelope_batch as joint
    import rank_inferred_batch as inferred
    raw,tree,pins,nodes,refs,_,queries,claim = build_fixture(4,list(combinations(range(4),2)),guards=True)
    results=[]
    for derive in (False,True):
        def match(actual):
            assert {k:tuple(v) for k,v in actual.items()} == refs
        roots={k:(None,)*len(v) for k,v in refs.items()} if derive else refs
        for tariff in (joint.Tariff(),joint.Tariff(1,4)):
            _,_,exact=joint.plan(nodes,queries,claim,pins,len(raw),tariff,bulk=True,derive_roots=derive)
            _,_,stats=joint.plan(nodes,queries,claim,pins,len(raw),tariff,bulk=True,derive_roots=derive,rounded=True)
            assert stats["certified_lower"]<=exact["score"]<=stats["score"]
            packet,measured=inferred.encode(tree.at(len(raw)),nodes,queries,claim,pins,raw,tariff,
                                            strategy="mixed",derive_roots=derive,bulk=True,rounded=True)
            answers,actual=inferred.read(len(raw),roots,queries,pins,packet,bind_roots=match if derive else None)
            assert all(answers[key,size,lo,hi,last]==tuple((p,raw[p]) for p in claim[key])
                       for key,rs in queries.items() for size,lo,hi,last in rs)
            score=tariff.byte*(actual["bytes"]-actual["table_bytes"])+tariff.hash*actual["hashes"]
            assert score==measured["cost"]
            results.append(dict(derived=derive,lower=stats["certified_lower"],fixed_optimum=exact["score"],
                                fixed_actual=stats["score"],wire=score))
    return results


def run():
    rng=Random(5332)
    models=[physical(rng) for _ in range(100)]
    models.append(odd_cover())
    models.append(OpeningModel((0,0),(-1,-1),(0,1),(-1,-1),((0,1),),0))
    fractional=0
    for m in models:
        cost,lo,frac,rounds=certificate(m)
        best=brute(m)
        assert lo<=best<=cost
        fractional+=frac
        if best==0:
            assert cost==0
        # Also run the conditional-expectation routine at an exactly feasible
        # deliberately fractional point. This exercises signed frontier terms.
        allowed=m.allowed()
        x=[0 if not ok else 8 if m.fixed[i]==1 else 5 for i,ok in enumerate(allowed)]
        for group in m.groups:
            if sum(x[v] for v in group)<8:
                x[next(v for v in group if allowed[v])]=8
        for i in reversed(range(len(x))):
            if m.parents[i]>=0:
                x[m.parents[i]]=max(x[m.parents[i]],x[i])
        selected,r,actual=round_routes(m,8,x)
        assert r==rounds and m.value(selected)==actual and 16*actual<=3*r*m.value(x,8)
    assert fractional
    return dict(models=len(models),fractional_lp=fractional,triangle_optimum=brute(odd_cover()),
                native=native(),bulk=native_bulk())


if __name__ == "__main__":
    print(json.dumps(run(),sort_keys=True))
