"""Enumerate complete native programs before comparing the hierarchical discount optimum."""

from itertools import combinations, product
import json
from random import Random
from struct import pack

from check_rank_envelope_batch import forest, claimed_and_answers
import rank_bulk_codec as codec
import rank_envelope_batch as joint
import rank_inferred_batch as inferred


def all_programs(node,root,w,positions,demand):
    p=node.ref
    if not demand.uncertain(p):
        yield (bytes([0]) if root else codec.opaque(p,w)),set()
    if node.children is None:
        if p.first in positions:
            yield bytes([2])+(b"" if root else p.first.to_bytes(w,"big")),{p.first}
        return
    a,b=node.children
    for (x,left),(y,right) in product(all_programs(a,False,w,positions,demand),all_programs(b,False,w,positions,demand)):
        union=left|right
        yield bytes([3])+x+y,union
        if len(union)==p.count:
            # All small test roots use the actual canonical input shape.
            yield codec.bulk_wire(node,w,root),union


def run():
    rng=Random(38)
    executions=0
    for _ in range(28):
        raw=[bytes([v])*(v%4+1) for v in range(5)]
        keys={k:tuple(sorted(rng.sample(range(5),rng.randrange(1,5)))) for k in (b"A",b"B")}
        tree,trees=forest(raw,keys)
        refs={k:[n.ref for n in ns] for k,ns in trees.items()}
        pins={n:tree.at(n).root for n in (3,5)}
        qs={k:[(5,0,5,False),(3,0,3,True)] for k in keys}
        claimed,truth=claimed_and_answers(qs,keys,raw)
        wanted=tuple(sorted(set().union(*claimed.values())))
        bodies=b"".join(pack(">I",len(raw[p]))+raw[p] for p in wanted)
        tariff=joint.Tariff(rng.randrange(1,3),rng.randrange(3))
        for derived in (False,True):
            opts=[list(all_programs(trees[k][0],not derived,1,wanted,joint.Demand(qs[k],claimed[k],pins))) for k in keys]
            best=None
            def bind(values):
                if refs!=values:
                    raise ValueError("different simulated source roots")
            inputs={k:[None] for k in keys} if derived else refs
            for n in range(len(wanted)+1):
                for selected in combinations(wanted,n):
                    tail=bytearray()
                    if not selected:
                        tail.append(0)
                    elif selected==wanted:
                        tail.append(1)
                    else:
                        tail.extend((2,sum(1<<i for i,p in enumerate(wanted) if p in selected)))
                    joint._raw_packet(tree.at(5),(3,),selected,pins,tail)
                    for (x,px),(y,py) in product(*opts):
                        if px|py|set(selected)!=set(wanted):
                            continue
                        wire=(b"RBroots2" if derived else b"RBinfer2")+x+y+bodies+tail
                        answers,m=inferred.read(5,inputs,qs,pins,wire,bind_roots=bind if derived else None)
                        assert answers==truth
                        cost=tariff.byte*(len(wire)-len(bodies))+tariff.hash*m["hashes"]
                        best=cost if best is None else min(best,cost)
                        executions+=1
            wire,stat=inferred.encode(tree.at(5),trees,qs,claimed,pins,raw,tariff,derive_roots=derived,bulk=True)
            assert inferred.read(5,inputs,qs,pins,wire,bind_roots=bind if derived else None)[0]==truth
            assert stat["cost"]==best
    return dict(independent_programs=executions)


if __name__=="__main__":
    print(json.dumps(run()))
