"""Verify every retained stop, provider join cap, and spacing constraints on real-hash ragged shapes."""

from itertools import product
from random import Random

from budgeted_successor_archive import catalogue,decode,encode,open_catalogue,regular
from ct_cold_disclosure import TreeHash
from single_successor_index import Index,point_sections
from successor_path_archive import needed_words,stop


def audit():
    checked = 0
    rng = Random(7942)
    for n in (0,1,2,7,8,9,31,32,33,64,113):
        raw = [b'raw'+i.to_bytes(2,'big') for i in range(n)]
        labels = [{k for k in range(7) if rng.randrange(6)==0} for _ in raw]
        rows = sorted((k,p,TreeHash.leaf(raw[p])) for p,keys in enumerate(labels) for k in keys)
        index = Index(rows)
        ordinary = open_catalogue(catalogue(index),n)
        assert not hasattr(ordinary,'chains') and not hasattr(ordinary,'occ')
        for extra,limit,stride in product((0,1,4),(0,1,2,7,16,64),(1,4,21)):
            selected = regular(index,extra)
            encoded,counts = encode(index,selected,limit,stride)
            view,points,work = decode(ordinary,encoded)
            assert selected == points and counts['chain_words'] == sum(len(ps)//stride for ps in index.by_key.values())
            for k,ps in index.by_key.items():
                for r in range(len(ps)+1):
                    assert any(stop(index,k,j) in points for j in range(r,min(len(ps),r+extra)+1))
            for t,i in selected:
                new = (view.occ,view.term)[t]
                old = (index.occ,index.term)[t].at(new.count)
                initial = work.copy()
                for a,w,_ in point_sections(new.count,i):
                    assert new.subroot(a,w) == old.subroot(a,w)
                assert work['merkle_joins']-initial['merkle_joins'] <= limit
                assert work['chain_steps']-initial['chain_steps'] <= (stride-1)*(work['state_reads']-initial['state_reads'])
                checked += 1
    for h in range(8):
        n = 1 << h
        for shift in range(h+1):
            width = 1 << shift
            m = n//width
            selected = {(0,j) for j in range(width-1,n,width)}
            assert len(needed_words((n,),selected)) == 2*m-2+m*shift
    print(checked,'native point proofs under measured join budgets and 36 exact dyadic archive counts')


if __name__ == '__main__':
    audit()
