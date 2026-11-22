"""Check the +1 shape criterion and independently optimize real prefix-hash archives and ancestor radii."""

from functools import cache
from itertools import product
import json

from binary_batch_cost import minimax_internal_hashes
from check_binary_batch_optimum import costs, rfc_tree, shapes
from ct_cold_disclosure import TreeHash


def ancestors(b):
    out=[]
    while b:
        b&=b-1
        out.append(b)
    return tuple(out)


def left_turns(s):
    return 0 if s is None else max(1+left_turns(s[0]),left_turns(s[1]))


def sizes(n):
    return [1<<j for j in reversed(range(n.bit_length())) if n>>j&1]


def expand(shape, leaves):
    if shape is None:
        return next(leaves)
    return expand(shape[0],leaves),expand(shape[1],leaves)


def profiles():
    checked=good=0
    for n in range(1,64):
        widths=sizes(n)
        for shape in shapes(len(widths)):
            t=expand(shape,iter(map(rfc_tree,widths)))
            defect=max(v-minimax_internal_hashes(n,k) for k,v in enumerate(costs(t)) if k)
            assert (defect<=1)==(left_turns(shape)<=2)
            checked+=1
            good+=defect<=1
    # This six-record legal +1 layout has no four-leaf subexpression at the beginning.
    alternative=rfc_tree(3),rfc_tree(3)
    assert max(v-minimax_internal_hashes(6,k) for k,v in enumerate(costs(alternative)) if k)==1
    assert alternative!=rfc_tree(6)
    return checked,good


@cache
def physical(n, shape):
    t=expand(shape,iter(map(rfc_tree,sizes(n))))
    used=set()
    i=0
    def hash_tree(s):
        nonlocal i
        if s is None:
            i+=1
            return TreeHash.leaf(i.to_bytes(4,"big"))
        root=TreeHash.join(hash_tree(s[0]),hash_tree(s[1]))
        used.add(root)
        return root
    hash_tree(t)
    assert i==n
    return frozenset(used)


def radius_minimum(n):
    parents=[ancestors(b) for b in range(n+1)]
    best=None
    count=0
    for L in product(*(range(1,len(path)+1) for path in parents[1:])):
        distances=[0]
        for b,l in enumerate(L,1):
            distances.append(1+min(distances[a] for a in parents[b][:l]))
        price=n-n.bit_count()+sum(L)+sum(distances)-2*n
        best=price if best is None else min(best,price)
        count+=1
    return count,best


def archives():
    states={frozenset()}
    table=[]
    cases=0
    for n in range(1,16):
        options=[physical(n,s) for s in shapes(n.bit_count()) if left_turns(s)<=2]
        states={previous|current for previous in states for current in options}
        tested,predicted=radius_minimum(n)
        exact=min(map(len,states))
        assert exact==predicted
        cases+=tested
        table.append(dict(n=n,distinct_archives=len(states),optimal_hashes=exact))
    return table,cases


def descendant_mass():
    cases=0
    for h in range(1,9):
        count=1<<h
        tree=[{n,*ancestors(n)} for n in range(count)]
        for b in range(1,count):
            descendants={n for n,path in enumerate(tree) if b in path}
            assert descendants==set(range(b,b+(b&-b)))
            cases+=1
    return cases


if __name__=="__main__":
    shape_cases,within_one=profiles()
    table,radii=archives()
    print(json.dumps(dict(shape_cases=shape_cases,within_one=within_one,radius_assignments=radii,
                          direct_sha_archives=table,descendant_counts=descendant_mass()),sort_keys=True))
