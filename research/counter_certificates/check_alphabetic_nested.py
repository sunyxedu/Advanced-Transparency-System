"""Check optimal constrained grafts, sharp multi-key windows and authenticated dictionary boundaries."""

from itertools import product
import json
from random import Random

from alphabetic_group_history import History
from binary_batch_cost import minimax_internal_hashes
from check_alphabetic_groups import ordered,profile,rfc
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
import weighted_group_dictionary as directory


def compose(trees):
    graft=History(lambda a,b:(a,b))
    for tree in trees:
        graft.append(tree,profile(tree)[1])
    return graft.root()


def nested():
    cases=alternatives=0
    rand=Random(3802)
    for length in range(1,8):
        for _ in range(40 if length<6 else 5):
            groups=tuple(tuple(rfc(rand.randint(1,4)) for _ in range(rand.randint(1,3))) for _ in range(length))
            tree=compose(tuple(compose(g) for g in groups))
            optimal=profile(tree)
            for inners in product(*(ordered(g) for g in groups)):
                for trial in ordered(inners):
                    assert all(a<=b for a,b in zip(optimal,profile(trial),strict=True))
                    alternatives+=1
            cases+=1
    return cases,alternatives


def sharp():
    result=[]
    for depth in range(1,5):
        for k in range(1,6):
            h=(2*depth*k).bit_length()+1
            m=(1<<(h-1))+1
            atom=rfc(m)
            for _ in range(depth-1):
                atom=compose((1,atom,1))
            tree=compose((1,*((atom,1)*k)))
            n=k*(1<<(h-1))+2*depth*k+1
            cost=profile(tree)[k]
            assert len(profile(tree))==n+1 and cost-minimax_internal_hashes(n,k)==2*depth*k
            result.append(dict(layers=depth,k=k,n=n,forced_excess=2*depth*k))
    return result


def openings():
    checked=0
    rng=Random(1236)
    for n in range(1,10):
        leaves=[TreeHash.leaf(i.to_bytes(2,'big')) for i in range(n)]
        for hs in ([0]*n,list(range(n)),list(reversed(range(n))),[rng.randint(0,9) for _ in leaves]):
            root=directory.tree(zip(leaves,hs,strict=True))
            for mask in range(1,1<<n):
                indices=[i for i in range(n) if mask>>i&1]
                encoded=directory.prove(root,indices)
                r=Reader(encoded)
                assert directory.read(n,indices,r,leaves.__getitem__)==root.root
                r.done()
                if encoded:
                    try:
                        bad=directory.read(n,indices,Reader(encoded[:-1]),leaves.__getitem__)
                    except ValueError:
                        pass
                    else:
                        assert bad!=root.root
                checked+=1
    return checked


if __name__=='__main__':
    cases,choices=nested()
    print(json.dumps(dict(key_dictionaries=cases,alternative_nested_shapes=choices,sharp=sharp(),
                         weighted_directory_openings=openings()),sort_keys=True))
