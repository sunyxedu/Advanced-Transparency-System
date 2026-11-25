"""Independent sorted-map, canonical POST, and genuine unchanged-root attack regressions."""

from collections import defaultdict
from hashlib import sha256
from itertools import product
from random import Random

from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from grouped_incidence_avl import GENESIS
from incidence_merkle import POST,post_leaf,post_split,join


def canonical(values):
    if len(values)==1:return post_leaf(*values[0])
    cut=post_split(len(values))
    return join(POST,canonical(values[:cut]),canonical(values[cut:]))


def ordered(node,truth,bare):
    if node.h==1:
        ps=truth[node.name]
        assert node.n==len(ps) and node.post.digest==canonical(ps).digest
        return [node.name]
    a=ordered(node.left,truth,bare);b=ordered(node.right,truth,bare)
    assert abs(node.left.h-node.right.h)<=1 and node.h==1+max(node.left.h,node.right.h)
    assert a[-1]<node.name<=b[0] and (not bare or node.name==b[0])
    return a+b


def denies(call):
    try:call()
    except (ValueError,TypeError,AssertionError,IndexError):return
    raise ValueError("invalid native proof was accepted")


def check():
    import grouped_incidence_avl as split
    import grouped_incidence_neighbors as neighbor
    import grouped_incidence_query as split_query
    import grouped_incidence_neighbor_query as neighbor_query
    rng=Random(37499);cases=0
    keys=[b"aaa",b"aabbbbbbbbb",b"aabbbbbbbbbX",b"aazzz",b"zzz"]
    sets=[*product(range(3),repeat=5),*(rng.choices(range(5),k=27) for _ in range(28))]
    for seq in sets:
        for engine,q,bare in [(split,split_query,False),(neighbor,neighbor_query,True)]:
            rows=[str(p).encode() for p in range(len(seq))];dates=sorted({1,2,4,len(seq)})
            old=None;pin=GENESIS;base=0;truth=defaultdict(list);positions=defaultdict(list)
            for e,t in enumerate(dates,1):
                frame=defaultdict(list)
                for p in range(base,t):
                    k=keys[seq[p]];pair=(p,TreeHash.leaf(rows[p]))
                    frame[k].append(pair);truth[k].append(pair);positions[k].append(p)
                source=sorted(frame.items())
                nxt,tree,w,_=engine.epoch(pin,source,old=old,stage=e)
                accepted,_,_,_=engine.epoch(pin,source,wire=w,stage=e)
                assert nxt==accepted and ordered(tree,truth,bare)==sorted(truth)
                for k,lo,hi,last in [(keys[seq[t-1]],t//2,t,False),(keys[seq[t-1]],0,t,True),
                                      (b"!before",0,t,False),(b"az",0,t,False),(b"zzzzz",0,t,False)]:
                    proof,ps,_=q.serve(nxt,tree,positions,t,k,lo,hi,latest=last)
                    expected=[p for p in positions.get(k,()) if lo<=p<hi]
                    if last:expected=expected[-1:]
                    data=[rows[p] for p in expected]
                    assert ps==expected and q.read(nxt,t,k,lo,hi,proof,data,latest=last)==list(zip(ps,data))
                old,pin,base=tree,nxt,t
            cases+=1
    # Preserve the real old root while denying the necessary successor information for a birth.
    starter=[(b"aa",[(0,TreeHash.leaf(b"a"))]),(b"zz",[(1,TreeHash.leaf(b"z"))])]
    p,old,_,_=neighbor.epoch(GENESIS,starter)
    source=[(b"bb",[(2,TreeHash.leaf(b"new"))])]
    head,v,wire,_=neighbor.epoch(p,source,old=old,stage=2)
    tag,words,cut,post=decode(wire)
    assert cut[0]==2 and cut[2][0]==0
    reduced=[2,cut[1],[1,old.right.cached]]
    denies(lambda:neighbor.epoch(p,source,wire=encode([tag,words,reduced,post]),stage=2))
    visible,ps,_=neighbor_query.serve(head,v,{b"bb":[2]},3,b"bb",0,3)
    denies(lambda:neighbor_query.read(head,3,b"bb",0,3,visible,[b"forged"]))
    missing,_,_=neighbor_query.serve(p,old,{},2,b"bb",0,2)
    assert missing
    tag,c=decode(missing)
    assert c[0]==1
    hidden=[1,c[1],[1,old.right.cached]]
    denies(lambda:neighbor_query.read(p,2,b"bb",0,2,encode([tag,hidden]),[]))
    denies(lambda:neighbor_query.read(p,2,b"aa",0,2,missing,[]))
    print("independent chronological histories",cases,"unchanged-authentic-root negative controls",4)


if __name__=="__main__":check()
