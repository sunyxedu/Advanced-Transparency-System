"""Compare the globally smallest exact root menu to enumeration of all possible alphabetic trees."""

from collections import Counter
from random import Random
import json

import compatible_graft_layouts as solver
from check_weighted_graft_menu import marginals,trees,shape
import weighted_occurrence_profile as costs


def run():
    rng=Random(8161)
    examples=[[2,1,1,1,2]]
    for n in range(2,8):
        for _ in range(12):
            examples.append([rng.randint(1,6) for _ in range(n)])
    checked=shapes=0
    distribution=Counter()
    for sizes in examples:
        h,base=[],Counter()
        inert=[]
        for count in sizes:
            height,terms=costs.canonical(count)
            profile=costs.positive_parts(dict(terms))
            slopes=[profile[j]-profile[j+1] for j in range(len(profile)-1)]
            leaf=[sum(v>i for v in slopes) for i in range(count)]
            h.append(costs.gate(base,height,2))
            base.update(dict(terms))
            inert.extend(leaf[1:])
        values={}
        for tree in trees(0,len(h)):
            m=sorted([*marginals(tree,h,2),*inert],reverse=True)
            row=tuple(sum(m[:k]) for k in range(1,len(m)+1))
            values[row]=True
            shapes+=1
        ideal=list(map(min,zip(*values,strict=True)))
        masks={sum(1<<i for i,(a,b) in enumerate(zip(row,ideal,strict=True)) if a==b) for row in values}
        reachable={0}
        needed=0
        while (1<<len(ideal))-1 not in reachable:
            reachable={u|v for u in reachable for v in masks}
            needed+=1
        actual,_=solver.exact_menu(h,costs.positive_parts(base),sum(sizes))
        assert needed==len(actual)
        options=[sorted([*marginals(shape(tree),h,2),*inert],reverse=True) for tree in actual]
        assert all(min(sum(p[:k]) for p in options)==v for k,v in enumerate(ideal,1))
        checked+=len(ideal)
        distribution[needed]+=1
    return dict(source_instances=len(examples),all_native_shapes=shapes,cardinalities=checked,minimum_root_counts=distribution)


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True))
