"""Independent cut enumeration, original RFC comparisons and detached alternate-prefix openings."""

from functools import lru_cache
import json
from random import Random

from banded_peak_log import Layout
from check_banded_peak_log import reject
from ct_cold_disclosure import TreeHash
from nested_peak_log import NestedLayout
from peak_signed_frontier import Frontier
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency


RFC=Layout()
NESTED=NestedLayout.growing()


def full_nodes(layout,n):
    nodes={}
    def walk(v):
        if v.size==1:
            result=v.start
        else:
            a,b=v.children()
            result=walk(a),walk(b)
        nodes[v.start,v.size]=result
        return result
    if n:
        walk(layout.tree(n))
    return nodes


def independent(trees,sizes,required,known):
    """Optimize over both sending a legal opaque whole digest and splitting it. Uses fully expanded shapes."""
    @lru_cache(None)
    def step(a,w,shape):
        last=a+w
        covered=all(n<=a or n>=last and t.get((a,w))==shape for n,t in zip(sizes,trees,strict=True))
        whole=any(n==w and a==0 for n in sizes)
        want=any(a<=p<last for p in required)
        best=1 if covered and not want else 1<<30
        if covered and not want and (whole or all(p in known for p in range(a,last))):
            best=0
        if w==1:
            return min(best,0 if a in known else 1)
        left,right=shape
        def length(t):
            return 1 if type(t) is int else length(t[0])+length(t[1])
        d=length(left)
        return min(best,step(a,d,left)+step(a+d,w-d,right))
    n=sizes[-1]
    return step(0,n,trees[-1][0,n]) if n else 0


def archives(n):
    rows=[i.to_bytes(3,'big') for i in range(n)]
    tree=Directory(TreeHash,True)
    for v in rows:
        tree.append_leaf(TreeHash.leaf(v))
    def native(b):
        if b is None:
            return TreeHash.empty
        if b.left is None:
            return tree.layers[b.size.bit_length()-1][b.start//b.size]
        return TreeHash.join(native(b.left),native(b.right))
    return rows,tree,native


def exhaustive():
    layouts=[RFC,Layout((0,1,3),True),Layout((0,1,2),False),NestedLayout(((0,1),(2,3),(4,)))]
    rows,_,native=archives(15)
    rng=Random(13916)
    total=structural=optional=0
    for n in range(0,12):
        for m in range(n+1):
            for layout in layouts:
                for other in layouts:
                    specs=[(layout,m),(other,n)]
                    shapes=[full_nodes(l,t) for l,t in specs]
                    roots=[native(l.tree(t)) for l,t in specs]
                    # Enumerate every demand on very small instances, then independent mixed demand/payload subsets.
                    masks=list(range(1<<n)) if n<=6 else [0,(1<<n)-1,*[rng.getrandbits(n) for _ in range(7)]]
                    for mask in masks:
                        req=tuple(i for i in range(n) if mask>>i&1)
                        known={i:rows[i] for i in range(n) if i in req or rng.randrange(3)==0}
                        frontier=Frontier(specs,req)
                        wire=frontier.prove(native,known)
                        actual=frontier.verify(roots,known,wire)
                        assert actual['sibling_hashes']==independent(shapes,(m,n),req,known)
                        total+=1
                        optional+=len(known)>len(req)
                        structural+=m==n and shapes[0]!=shapes[1]
    return dict(independent_optima=total,optional_preknown_cases=optional,distinct_same_size_shapes=structural)


def native_controls():
    rows,tree,native=archives(257)
    cases=checks=equal=0
    for n in range(1,258):
        for m in sorted({0,1,n//3,n//2,max(0,n-1),n}):
            old=NESTED.tree(m)
            specs=[(NESTED,m),(RFC,n)]
            roots=[native(old),tree.at(n).root]
            ordinary=consistency_path(tree.at(n),m)
            verify_consistency(m,n,tree.at(m).root,tree.at(n).root,ordinary)
            for choices in ((),tuple(sorted({0,m//3,max(0,m-1),n-1})),tuple(range(n))):
                raw={p:rows[p] for p in choices}
                f=Frontier(specs,choices)
                wire=f.prove(native,raw)
                checked=f.verify(roots,raw,wire,rfc_prefixes=(m,) if m<n else ())
                if m<n:
                    assert checked['rfc_prefixes'][m]==tree.at(m).root
                    assert checked['additional_rfc_forks']<=max(0,m.bit_count()-1)
                    held=Frontier([(RFC,m),(RFC,n)],choices)
                    assert held.prove(native,raw)==wire
                    held.verify((tree.at(m).root,roots[1]),raw,wire)
                    both=Frontier([(NESTED,m),(RFC,m),(RFC,n)],choices)
                    assert both.prove(native,raw)==wire
                    both.verify((roots[0],tree.at(m).root,roots[1]),raw,wire)
                    equal+=1
                    if not choices:
                        assert sorted(wire[i:i+32] for i in range(0,len(wire),32))==sorted(ordinary)
                if wire:
                    reject(lambda:f.verify(roots,raw,wire[:-32]))
                    reject(lambda:f.verify(roots,raw,wire[:-32]+bytes(32)))
                    checks+=2
                if choices:
                    wrong=dict(raw);wrong[choices[0]]=b'wrong'
                    reject(lambda:f.verify(roots,wrong,wire))
                    checks+=1
                cases+=1
    return dict(native_cases=cases,native_and_alternative_same_wire=equal,rejections=checks)


if __name__=='__main__':
    print(json.dumps(exhaustive()|native_controls(),indent=2))
