"""Independent labelled graph enumeration, direct one-query simulations, and archive lower-bound tests."""

from itertools import combinations,product
from random import Random

from native_onehash_cover import cover_graph,verify_cover


def graph(n,edges):
    adj={v:set() for v in range(n)}
    for a,b in edges:adj[a].add(b);adj[b].add(a)
    return adj


def feasible_cover(adj,vertices):
    return all(u in vertices or v in vertices for u,ns in adj.items() for v in ns)


def optimum(adj):
    nodes=tuple(adj)
    for k in range(len(nodes)+1):
        for group in combinations(nodes,k):
            if feasible_cover(adj,set(group)):return k


def check(adj,exact=True):
    chosen,proof,stats=cover_graph(adj)
    result=verify_cover(adj,chosen,proof)
    val=optimum(adj)
    assert feasible_cover(adj,chosen) and result['lower']<=val<=len(chosen)<=2*result['lower']
    if exact:assert result['exact'] and val==len(chosen)
    return chosen,proof,stats


def reject(test):
    try:test()
    except ValueError:return
    raise AssertionError('invalid one-hash witness accepted')


def service_law():
    # Later indices are binary or unary native terms. Primitive preimages are
    # freely addressable but their typed digests are ordinary paid hashes.
    kids=[(),(),(),(0,1),(0,2),(3,4),(4,),(5,6)]
    n=len(kids);checked=0
    for choices in product(range(3),repeat=n):
        held={i for i,s in enumerate(choices) if s==1}
        extra={i for i,s in enumerate(choices) if s==2}
        values=held|extra
        def fresh(root):
            seen=set()
            def get(v):
                if v in values or v in seen:return
                for c in kids[v]:get(c)
                seen.add(v)
            get(root)
            return len(seen)
        edges=[(v,c) for v,cs in enumerate(kids) if v not in held for c in cs if c not in held]
        assert (max(map(fresh,range(n)))<=1)==all(u in extra or v in extra for u,v in edges)
        checked+=1
    return checked


def global_law():
    rng=Random(993);tested=0
    for _ in range(180):
        n=rng.randrange(1,9);e=rng.randrange(1,5)
        periods=[(a,rng.randrange(a,e)) for a in [rng.randrange(e) for _ in range(n)]]
        budgets=[rng.randrange(n+1) for _ in range(e)]
        edges=[(a,b) for a,b in combinations(range(n),2) if rng.randrange(4)==0]
        adj=graph(n,edges);valid=[]
        for mask in range(1<<n):
            keep={i for i in range(n) if mask>>i&1}
            if feasible_cover(adj,keep) and all(sum(i not in keep and a<=t<=b for i,(a,b) in enumerate(periods))<=budgets[t] for t in range(e)):
                valid.append(len(keep))
        actual=min(valid)
        for d in range(1<<e):
            dates=[t for t in range(e) if d>>t&1]
            hit={i for i,(a,b) in enumerate(periods) if any(a<=t<=b for t in dates)}
            outside={i:set(xs)-hit for i,xs in adj.items() if i not in hit}
            lower=len(hit)-sum(budgets[t] for t in dates)+optimum(outside)
            assert lower<=actual
            tested+=1
    # With one date and budget two, buying the star center already meets both
    # requirements. Fixing the leaf-only minimum base would require a second word.
    star=graph(3,[(0,1),(0,2)])
    assert optimum(star)==1 and optimum({0:{2},2:{0}})==1
    return tested


def run():
    count=0
    for n in range(6):
        all_edges=list(combinations(range(n),2))
        for mask in range(1<<len(all_edges)):
            g=graph(n,[edge for i,edge in enumerate(all_edges) if mask>>i&1])
            check(g);count+=1
    rng=Random(2412)
    for _ in range(400):
        n=rng.randrange(1,11);edges=[(i,j) for i in range(n) for j in range(i,n) if rng.randrange(5)==0]
        check(graph(n,edges));count+=1
    g=graph(5,list(combinations(range(5),2)))
    selected,cert,info=check(g)
    assert info['small_exact_blocks']==1
    loose,w,price=cover_graph(g,small_limit=0)
    assert price['lower']<=4<=len(loose)<=2*price['lower']
    reject(lambda:verify_cover(g,set(),cert))
    reject(lambda:verify_cover(g,selected,{'packing':[[0,1],[1,2]],'small':[]}))
    reject(lambda:verify_cover(g,selected,{'packing':[[0,1,2,3]],'small':[]}))
    reject(lambda:verify_cover(g,selected,{'packing':[],'small':[[list(g),5]]}))
    reject(lambda:cover_graph({0:{1},1:set()}))
    crown=graph(8,[(a,z) for a in (0,1) for z in range(2,8)]+list(combinations([5,6,7],2)))
    assert check(crown)[2]['persistency_pairs']>=2
    print(count,'independent graph optima;',service_law(),'native term/base/upgrade instances;',global_law(),
          'global date-plus-outside lower checks; 5 malformed certificates or graphs rejected')


if __name__=='__main__':run()
