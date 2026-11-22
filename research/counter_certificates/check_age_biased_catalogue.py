"""Exhaustive chronological Kraft bounds and native point/batch proofs across append and endpoint replacement."""

from functools import lru_cache
from hashlib import sha256
from itertools import combinations,combinations_with_replacement
import json
from random import Random
from struct import pack

from age_biased_catalogue import AgeCatalogue,Geometry,age_root,budget,read,read_many
from ct_cold_disclosure import TreeHash
from weighted_group_dictionary import branch


def raw(i,j):
    return sha256(pack('>QQ',i,j)).digest()


@lru_cache(None)
def profiles(n):
    if n==1:
        return [(0,)]
    return [tuple(x+1 for x in left+right) for k in range(1,n)
            for left in profiles(k) for right in profiles(n-k)]


def integer_optima():
    tests=0
    for n in range(1,9):
        trees=profiles(n)
        for b in combinations_with_replacement(range(5),n):
            denominator=1<<max(b)
            total=sum(denominator>>v for v in b)
            opt=(total-1).bit_length()-max(b)
            brute=min(max(d-x for d,x in zip(ds,b)) for ds in trees)
            assert brute==opt
            tests+=1
    # The middle leaf cannot consume one complete root branch with nonempty letters on both sides.
    b=(2,1,2)
    assert sum(4>>i for i in b)==4 and min(max(d-x for d,x in zip(p,b)) for p in profiles(3))==1
    return tests


def exact_root(values):
    g=Geometry(len(values))
    def subtree(a,e):
        if e==a+1:
            return values[a]
        k=g.split(a,e)
        return branch(k-a,subtree(a,k),e-k,subtree(k,e))
    return subtree(0,len(values)) if values else TreeHash.empty


def dynamic():
    rng=Random(127)
    values=[raw(0,0)]
    writer=AgeCatalogue(values)
    full=updates=0
    tests=0
    raw_time=0
    while len(values)<1130:
        raw_time+=1
        n=len(values)
        new=raw_time%7
        additions=[raw(i,raw_time) for i in range(n,n+new)]
        changed={i:raw(i,raw_time) for i in rng.sample(range(n),min(n,(raw_time*3)%8))}
        hh=writer.publish(raw_time,additions,rewrite=changed)
        values.extend(additions)
        for i,h in changed.items():
            values[i]=h
        n=len(values)
        assert hh.count==n and hh.digest==age_root(iter(values))==exact_root(values)
        g=Geometry(n)
        chosen={0,n-1,n//2}
        for run in g.starts:
            chosen.update((max(0,run-1),run))
        if n<30:
            chosen=set(range(n))
        for i in chosen:
            p=writer.prove(i)
            assert len(p)//32==len(g.path(i))<=budget(i)+g.excess
            assert read(n,i,values[i],p)==hh.digest
        batches=list(combinations(range(n),min(n,3))) if n<12 else [(),tuple(sorted(chosen))]
        for batch in batches:
            leaves={i:values[i] for i in batch}
            w=writer.prove_many(batch)
            assert read_many(n,leaves,w)==hh.digest
            tests+=1
        updates+=writer.last_work['perfect_joins']+writer.last_work['tail_joins']
        full+=n-1
    for n in (1,3,4,7,19,56,112,210,464,1130):
        g=Geometry(n)
        assert max(len(g.path(i))-budget(i) for i in range(n))==g.excess
    state=writer.head
    for f in (lambda:writer.publish(raw_time+1,[raw(0,0)],rewrite=[(0,raw(0,1)),(0,raw(0,2))]),
              lambda:writer.publish(raw_time+1,[],rewrite={len(values):raw(0,0)}),
              lambda:writer.publish(raw_time,[raw(0,1)]),lambda:writer.publish(raw_time+1,[b'bad'])):
        try:
            f()
        except ValueError:
            continue
        raise AssertionError('malformed source change accepted')
    assert writer.head==state and writer.prove(0)
    return dict(issuances=raw_time,final=len(values),verified_native_multiproofs=tests,
                native_update_joins=updates,complete_rebuild_joins=full)


if __name__=='__main__':
    out=[]
    for n in (1,4,128,464,18170,54511,3*(2**32-1)+1):
        g=Geometry(n)
        out.append(dict(certificates=n,smallest_width_exponent=g.B,integer_kraft_mass=g.total,minimum_excess=g.excess))
    print(json.dumps(dict(brute_non_decreasing_budget_vectors=integer_optima(),dynamic=dynamic(),
                          finite_native_envelopes=out),sort_keys=True))
