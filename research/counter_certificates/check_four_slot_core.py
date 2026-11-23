"""Exhaust small physical hybrid trees and compare independent native updates and all old point proofs."""

from hashlib import sha256
from itertools import product
from random import Random

from balance_radix import Head
from ct_balance_log import route
from four_slot_archive import Store,reload,verify
from four_slot_layout import Test,local_plan,ordinary_or_slots,partitions
from four_slot_publisher import Canonical,Frozen,Geometry
from named_prefix_patricia import Layout,LEXICAL,Archive


def enumerate_trees(m):
    if len(m)==1:return [m[0]]
    result=[]
    for v in product(range(len(m)),repeat=len(m)):
        if min(v)!=0 or set(v)!=set(range(max(v)+1)) or not max(v):continue
        groups=[tuple(k for k,x in zip(m,v) if x==j) for j in range(max(v)+1)]
        if [x[0] for x in groups]!=sorted(x[0] for x in groups):continue
        result.extend(product(*(enumerate_trees(g) for g in groups)))
    return result


def optimizer():
    rng=Random(4754);runs=0
    for k in (2,3,4):
        trees=enumerate_trees(tuple(range(k)))
        for _ in range(60):
            masks={i:rng.randint(1,255) for i in range(k)}
            births={i:((m&-m).bit_length()-1 if rng.randrange(2) else 0) for i,m in masks.items()}
            def score(t):
                if type(t) is int:return masks[t],births[t],0,0
                children=list(map(score,t));ts=0;born=9;cost=0;worst=0
                for m,b,val,h in children:ts|=m;born=min(born,b);cost+=val;worst=max(worst,h)
                for day in range(8):
                    active=sum(c[1]<=day for c in children)
                    if ts>>day&1 and active>=2:cost+=2+(active==4)
                return ts,born,cost,worst+len(t)-1
            got=local_plan(masks,births,'best')
            assert (got.cost,got.proof)==min(score(tree)[2:] for tree in trees)
            runs+=1
    return runs


def real_proofs():
    rows=[('a'+str(i)).encode() for i in range(24)];rng=Random(81500);frames=[];heads={};activity={}
    for e in range(8):
        current=[]
        for name in rng.sample(rows,(3,6,8,9,7,11,12,16)[e]):
            k=route(name);old=heads.get(k);h=Head(e+1,1 if old is None else old.count+1,sha256(name+bytes([e])).digest())
            activity[k]=activity.get(k,0)|(1<<e);heads[k]=h;current.append((name,k,h))
        frames.append(current)
    names={k:name for rows in frames for name,k,_ in rows};tested=0
    for p in (0,LEXICAL):
        layout=Layout(p);base=Archive(Geometry(layout));native=Archive(layout)
        direct=[Canonical(base,kind) for kind in ('binary','radix4','paired')]
        frozen=[Frozen(names,activity,layout,mode) for mode in ('flat','binary','best')]
        past=[{}]
        for edits in frames:
            base.append(edits);native.append(edits)
            for c in direct:c.store.roots.append(c.emit(base.roots[-1]))
            for c in frozen:c.append(edits)
            old=past[-1].copy();old.update((k,h) for _,k,h in edits);past.append(old)
        assert [direct[0].store.root(e) for e in range(len(past))]==[native.root(e) for e in range(len(past))]
        for c in (*direct,*frozen):
            table=reload(c.store.packed()[0])
            assert table.roots and [table.root(e) for e in range(len(past))]==[c.store.root(e) for e in range(len(past))]
            for e,expected in enumerate(past):
                for name in [*rows,b'a0x',b'other',b'b']:
                    assert verify(layout,table.root(e),name,table.proof(e,name))==expected.get(route(name));tested+=1
            if isinstance(c,Frozen):
                actual=sum((2+(s.arity==4)) for s,_ in c.store.forks)
                assert c.plan_cost==actual
    gate,ids=ordinary_or_slots(Test(2,0,1,3),[(1|4,1),(2|8,2)])
    assert gate.kind==2   # Conditional second tests differ across the two original root sides.
    for x in range(16):assert gate.choose(Layout(0),x<<252)==((x>>2)&1 if x<8 else x&1)
    return tested


if __name__=='__main__':print(optimizer(),'exhaustive local costs;',real_proofs(),'old native point answers')
