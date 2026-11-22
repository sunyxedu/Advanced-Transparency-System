"""Exhaustively check byte/hash routing on small forests and verify shared history responses."""

from itertools import combinations, product
import json
from random import Random

from ct_cold_disclosure import TreeHash
import nested_postings as hist
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
from rank_page_cover import Directory


def forest(raw, keys):
    t=Directory(TreeHash,True)
    for data in raw:
        t.append_leaf(TreeHash.leaf(data))
    roots={}
    for k,positions in keys.items():
        g=hist.Group()
        for p in positions:
            g.append(hist.Node.single(p,TreeHash.leaf(raw[p])))
        roots[k]=[g.root()] if positions else []
    return t,roots


def expansions(k, root, node, demand, permitted):
    ref=node.ref
    if not demand.uncertain(ref):
        yield set(),set()
    if node.children is None:
        if ref.first in permitted:
            yield {(k,id(root),id(node))},{ref.first}
        return
    a,b=node.children
    for (x,p),(y,q) in product(expansions(k,root,a,demand,permitted),expansions(k,root,b,demand,permitted)):
        yield x|y|{(k,id(root),id(node))},p|q


def claimed_and_answers(requests,keys,raw):
    positions,expected={},{}
    for k,qs in requests.items():
        union=set()
        for size,lo,hi,last in qs:
            found=[p for p in keys[k] if lo<=p<hi]
            if last:
                found=found[-1:]
            union.update(found)
            expected[k,size,lo,hi,last]=tuple((p,raw[p]) for p in found)
        positions[k]=tuple(sorted(union))
    return positions,expected


def tiny(rng):
    raw=[bytes([i+21])*(i+1) for i in range(5)]
    keys={k:tuple(sorted(rng.sample(range(5),rng.randrange(1,4)))) for k in (b"a",b"b")}
    tree,roots=forest(raw,keys)
    refs={k:tuple(n.ref for n in nodes) for k,nodes in roots.items()}
    cutoff=rng.randrange(1,6)
    pins={i:tree.at(i).root for i in (0,cutoff,5)}
    queries={k:[] for k in keys}
    for k in keys:
        for n in (5,cutoff):
            lo=rng.randrange(n+1)
            hi=rng.randrange(lo,n+1)
            queries[k].append((n,lo,hi,bool(rng.randrange(2))))
    claimed,expected=claimed_and_answers(queries,keys,raw)
    wanted=sorted(set().union(*claimed.values()))
    opts=[list(expansions(k,ns[0],ns[0],joint.Demand(queries[k],claimed[k],pins),wanted)) for k,ns in roots.items()]
    prices=[joint.Tariff(),joint.Tariff(0,1),joint.Tariff(1,32)]
    best=[float("inf")]*len(prices)
    tested=0
    for k in range(len(wanted)+1):
        for chosen in combinations(wanted,k):
            for (xa,pa),(xb,pb) in product(*opts):
                if len(pa|pb|set(chosen))!=len(wanted):
                    continue
                wire,_=joint.encode(tree.at(5),roots,queries,claimed,pins,raw,choice=(chosen,xa|xb))
                result,m=joint.read(5,refs,queries,pins,wire)
                assert result==expected
                for i,t in enumerate(prices):
                    best[i]=min(best[i],t.byte*(len(wire)-m["table_bytes"])+t.hash*m["hashes"])
                tested+=1
    for opt,t in zip(best,prices,strict=True):
        wire,s=joint.encode(tree.at(5),roots,queries,claimed,pins,raw,t)
        result,m=joint.read(5,refs,queries,pins,wire)
        assert result==expected and opt==s["score"]==t.byte*(len(wire)-m["table_bytes"])+t.hash*m["hashes"]
        inferred_wire,s=inferred.encode(tree.at(5),roots,queries,claimed,pins,raw,t)
        result,m=inferred.read(5,refs,queries,pins,inferred_wire)
        assert result==expected and s["cost"]==t.byte*(len(inferred_wire)-m["table_bytes"])+t.hash*m["hashes"]
    return tested


def invalid(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("accepted a different original historical answer")


def edges():
    raw=[i.to_bytes(2,"big") for i in range(21)]
    positions={b"all":tuple(range(21)),b"jump":(1,19),b"empty":(),b"some":(0,4,9,10,13,17)}
    tree,roots=forest(raw,positions)
    refs={k:tuple(n.ref for n in ns) for k,ns in roots.items()}
    requests={k:[(13,1,13,False),(21,4,20,True),(18,9,18,False)] for k in positions}
    pins={n:tree.at(n).root for n in (13,18,21)}
    claimed,expected=claimed_and_answers(requests,positions,raw)
    wire,info=joint.encode(tree.at(21),roots,requests,claimed,pins,raw)
    assert joint.read(21,refs,requests,pins,wire)[0]==expected
    for key in (b"all",b"some"):
        wrong={**claimed,key:claimed[key][1:]}
        proof,_=joint.encode(tree.at(21),roots,requests,wrong,pins,raw)
        invalid(lambda:joint.read(21,refs,requests,pins,proof))
    invalid(lambda:joint.read(21,refs,requests,{**pins,13:b"?"*32},wire))
    invalid(lambda:joint.read(21,refs,requests,pins,wire+b"x"))
    for i in range(len(wire)):
        altered=wire[:i]+bytes([wire[i]^1])+wire[i+1:]
        try:
            result=joint.read(21,refs,requests,pins,altered)[0]
        except ValueError:
            continue
        assert result==expected
    inferred_wire,_=inferred.encode(tree.at(21),roots,requests,claimed,pins,raw)
    assert inferred.read(21,refs,requests,pins,inferred_wire)[0]==expected
    for i in range(len(inferred_wire)):
        altered=inferred_wire[:i]+bytes([inferred_wire[i]^1])+inferred_wire[i+1:]
        try:
            result=inferred.read(21,refs,requests,pins,altered)[0]
        except ValueError:
            continue
        assert result==expected
    for n in (0,1):
        data=raw[:n]
        t,f=forest(data,{b"k":tuple(range(n))})
        q={b"k":[(n,0,n,True)]}
        p={n:t.at(n).root}
        a={b"k":tuple(range(n))}
        b,st=joint.encode(t.at(n),f,q,a,p,data)
        assert joint.read(n,{b"k":tuple(x.ref for x in f[b"k"])},q,p,b)[0]==claimed_and_answers(q,a,data)[1]
    return info


def multiowner_price(rng):
    for _ in range(20):
        model=joint.Closure()
        for _ in range(9):
            model.node(rng.randrange(-15,16))
        model.arcs=[(1,0),(2,0),(3,0),(4,0),(5,6),(7,8)]
        groups=[(i,tuple(sorted(rng.sample(range(5,9),2)))) for i in range(1,5)]
        minimum=min(sum(c for c,s in zip(model.costs,x) if s) for x in product((False,True),repeat=9)
                    if all(not x[a] or x[b] for a,b in model.arcs)
                    and all(x[r] or any(not x[v] for v in vs) for r,vs in groups))
        bound,_=joint._price_bound(model,(),groups)
        assert bound<=minimum


def rank_queries():
    raw = tuple(bytes([i]) for i in range(7))
    windows = [(7,a,b,last) for a in range(8) for b in range(a,8) for last in (False,True)]
    cases = 0
    for mask in range(1 << len(raw)):
        positions = [i for i in range(7) if mask >> i & 1]
        for cut in (0,2,5):
            groups = [hist.Group(), hist.Group()]
            for i in positions:
                groups[int(i >= cut)].append(hist.Node.single(i,TreeHash.leaf(raw[i])))
            roots = [g.root() for g in groups if g.inputs]
            for j, query in enumerate(windows):
                batch = (query, windows[(3*j+5) % len(windows)], query)
                expected, _ = claimed_and_answers({b"k": batch},{b"k":positions},raw)
                assert joint.batch_positions(roots,batch) == expected[b"k"]
                cases += 1
    return cases


if __name__=="__main__":
    rng=Random(1781)
    multiowner_price(Random(73))
    print(json.dumps(dict(frontiers=sum(tiny(rng) for _ in range(46)),direct=edges(),rank_queries=rank_queries()),sort_keys=True))
