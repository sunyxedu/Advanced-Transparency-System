"""Check unique margin reconstruction, physical SHA frontiers, exact MaxCut costs and integral flow rounding."""

from collections import Counter,defaultdict
from hashlib import sha256
from itertools import combinations,product
from pathlib import Path
from random import Random
import json

import lonesum_rfc_cover as cover
from ct_cold_disclosure import TreeHash,visit
from rank_page_cover import Directory


AREA=Path('tmp/lonesum-rfc-cover-2026-11-23')


def margins(cols,d):
    return [sum(bool(c>>i&1) for c in cols) for i in range(d)],[c.bit_count() for c in cols]


def masks(n):
    return (frozenset(i for i in range(n) if v>>i&1) for v in range(1<<n))


def is_chain(cols):
    ordered=sorted(cols,key=int.bit_count)
    return all(cover.inside(a,b) for a,b in zip(ordered,ordered[1:]))


def oracle():
    unique=0
    for n,d in ((2,3),(3,2),(3,3)):
        classes=defaultdict(list);cells=list(product(range(1<<d),repeat=n))
        for c in cells:classes[tuple(map(tuple,margins(c,d)))].append(c)
        for c in cells:
            rr,cc=margins(c,d);options=classes[tuple(map(tuple,(rr,cc)))]
            for s in masks(n):
                opened={p:c[p] for p in s};same=[x for x in options if all(x[p]==v for p,v in opened.items())]
                try:decoded=cover.decode(rr,cc,opened)
                except ValueError:decoded=None
                assert (decoded==c)==(len(same)==1)==is_chain(c[p] for p in range(n) if p not in s)
                unique+=1
    return unique


def physical(cols,positions,open_raw,b):
    leaves=Directory(TreeHash,True)
    for item in open_raw:leaves.append_leaf(TreeHash.leaf(item))
    root=leaves.at(len(cols));tape=[];spans=[(p,p+1) for p in sorted(positions)]
    if spans:
        def outside(a,n):
            h=root.subroot(a,n);tape.append(h);return h
        assert visit(len(cols),spans,outside,lambda p:TreeHash.leaf(open_raw[p]),TreeHash.join)==root.root
    assert b==32
    return sum(len(open_raw[p]) for p in positions)+b*len(tape)


def reduction(v,edges):
    def typ(i,sign):return ((1<<(2*i))-1)|(1<<(2*i+sign))
    columns=[]
    for u,z in edges:columns.extend((typ(u,1),typ(z,0),typ(u,0),typ(z,1)))
    return tuple(columns)


def cut_value(v,edges):
    return max(sum((mask>>i^mask>>j)&1 for i,j in edges) for mask in range(1<<v))


def public_layers():
    es=((0,1),(0,2),(1,2));v=3;cs=reduction(v,es);n=len(cs)
    schedule=[layer for u,z in es for layer in (u,z,u,z)]
    original=margins(cs,2*v);ambiguous=[]
    for flags in range(1<<n):
        candidate=tuple(((1<<(2*layer))-1)|(1<<(2*layer+(flags>>p&1))) for p,layer in enumerate(schedule))
        if candidate!=cs and margins(candidate,2*v)==original:
            ambiguous.append(sum(1<<p for p in range(n) if candidate[p]!=cs[p]))
    for mode in range(1<<n):
        assert all(wrong&mode for wrong in ambiguous)==is_chain(cs[p] for p in range(n) if not(mode>>p&1))
    raw=[bytes([(c>>(2*layer+1))&1])+sha256(p.to_bytes(8,'big')).digest() for p,(c,layer) in enumerate(zip(cs,schedule))]
    want=2*len(es)*(33+32)-32*cut_value(v,es)
    value,selection,_=cover.exact(cs,[33]*n,32)
    assert want==value==physical(cs,selection,raw,32)
    return dict(valid_alternative_signs=len(ambiguous),checked_legal_masks=1<<n,signed_raw_width=33)


def graph_tests():
    tested=brute=sha_checks=0
    for v in (2,3,4):
        possible=list(combinations(range(v),2))
        for flags in range(1,1<<len(possible)):
            es=[e for i,e in enumerate(possible) if flags>>i&1];cs=reduction(v,es);n=len(cs);w=41;b=32
            raw=[c.to_bytes(8,'big')+sha256(i.to_bytes(8,'big')).digest()+b'!' for i,c in enumerate(cs)]
            want=2*len(es)*(w+b)-b*cut_value(v,es)
            value,used,_=cover.exact(cs,[w]*n,b);assert value==want and physical(cs,used,raw,b)==want;sha_checks+=1
            lp=cover.half_cover(cs,[w]*n,b);assert lp.twice_lower<=2*want<=2*lp.price<=2*lp.twice_lower
            rr,cc=margins(cs,2*v);assert cover.decode(rr,cc,{p:cs[p] for p in lp.opened})==cs
            if len(es)<=3:
                allowed=[s for s in masks(n) if is_chain(cs[p] for p in range(n) if p not in s)]
                tree=cover.Tree(n);assert min(tree.price(s,[w]*n,b) for s in allowed)==want;brute+=1
            tested+=1
    return dict(graphs=tested,exhaustive_leaf_subsets=brute,physical_sha256_witnesses=sha_checks)


def prices():
    rng=Random(9162);checked=0
    assert cover.decode([0],[],{})==() and cover.exact([],[],32)==(0,frozenset(),1)
    assert cover.half_cover([],[],32).price==0
    ladder=[(1<<i)-1 for i in range(80)]
    assert cover.exact(ladder,[32]*len(ladder),32,limit=1)==(0,frozenset(),1)
    for n in range(1,10):
        for j in range(45):
            cols=[rng.randrange(32) for _ in range(n)]
            weights=[rng.randrange(0,80) if j%2 else rng.randrange(32,100) for _ in cols]
            tree=cover.Tree(n);valid=[s for s in masks(n) if is_chain(cols[i] for i in range(n) if i not in s)]
            best=min(tree.price(s,weights,32) for s in valid)
            p=cover.half_cover(cols,weights,32)
            assert p.opened in valid and p.twice_lower<=2*best<=2*p.price<=2*p.twice_lower
            add=cover.independent(cols,weights)
            assert add in valid and sum(weights[i] for i in add)==min(sum(weights[i] for i in s) for s in valid)
            if min(weights)>=32:assert cover.exact(cols,weights,32)[0]==best
            checked+=1
    return checked


if __name__=='__main__':
    out={'margin_decisions':oracle(),'weighted_fee_cases':prices(),'public_layer_codec':public_layers(),**graph_tests()}
    AREA.mkdir(parents=True,exist_ok=True);(AREA/'oracle.json').write_text(json.dumps(out,indent=2)+'\n')
    print(out,flush=True)
