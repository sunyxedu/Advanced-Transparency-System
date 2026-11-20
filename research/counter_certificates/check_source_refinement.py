"""Compare source refinement with original positions and the exact crossing-node count."""

from hashlib import sha256
from itertools import combinations
from random import Random

from check_vindex_history import rejected
import nested_postings as hist
import source_refinement as refine


def tree(base, positions):
    group=hist.Group()
    for i in positions:
        group.append(hist.Node.single(base+i,sha256(i.to_bytes(8,"big")).digest()))
    return group.root()


def crosses(node, base, stride):
    if (node.ref.first-base)//stride == (node.ref.last-base)//stride:
        return 0
    return 1+sum(crosses(k,base,stride) for k in node.children)


def check(base,n,stride,data):
    nodes=[(key,tree(base,ps)) for key,ps in enumerate(data) if ps]
    refs=tuple((key,node.ref) for key,node in nodes)
    packets,proof=refine.open_packets(base,n,stride,nodes)
    verified=refine.verify_packets(base,n,stride,refs,proof)
    assert len(proof)==sum(crosses(node,base,stride) for _,node in nodes)
    assert len(verified)==(n+stride-1)//stride
    for i,(packet,public) in enumerate(zip(packets,verified,strict=True)):
        assert public==[(k,node.ref) for k,node in packet]
        lo,hi=base+i*stride,base+min(n,(i+1)*stride)
        keys=[]
        for k,ps in enumerate(data):
            selected=[base+j for j in ps if lo<=base+j<hi]
            if selected:
                keys.append(k)
                node=packet[len(keys)-1][1]
                answer=hist.read((node.ref,),lo,hi,False,hist.prove([node],lo,hi,False))
                assert [j for j,_ in answer]==selected
        assert keys==[k for k,_ in packet]
    if proof:
        rejected(refine.verify_packets,base,n,stride,refs,proof[:-1])
        a,b=proof[0]
        rejected(refine.verify_packets,base,n,stride,refs,((b,a),*proof[1:]))
    rejected(refine.verify_packets,base,n,stride,refs,(*proof,None))
    return len(proof)


if __name__=="__main__":
    total=cases=0
    for n in range(1,9):
        for k in range(n+1):
            for ps in combinations(range(n),k):
                for stride in range(1,n+2):
                    total+=check(2**40+3,n,stride,[ps])
                    cases+=1
    rng=Random(393)
    for _ in range(65):
        n=rng.randrange(1,95)
        data=[sorted(rng.sample(range(n),rng.randrange(n+1))) for _ in range(rng.randrange(1,9))]
        total+=check(103,n,rng.randrange(1,n+3),data)
        cases+=1
    print("exact refinements",cases,"authenticated crossing nodes",total)
