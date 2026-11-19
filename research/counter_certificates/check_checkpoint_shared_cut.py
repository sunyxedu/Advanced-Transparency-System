"""Compare every endpoint and detached read, including moving and reopening old subtrees within a batch."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
import checkpoint_routing as routing
import checkpoint_shared_cut as shared
import nested_postings as hist


def run(seed):
    rng = Random(seed)
    p = routing.Profile(256,2,4,40)
    basic = routing.Archive(p,Random(1))
    model = shared.Archive(p)
    keys = [0,1,2,3,4, *(rng.getrandbits(256) for _ in range(75))]
    truth, ordinal, calls, reads = {}, 0, 0, 0
    for b in range(240):
        n = rng.choice((0,1,2,4,7,11,17,64,90))
        rows = []
        for _ in range(n):
            key = rng.choice(keys if ordinal%3 else keys[:7])
            value = sha256(ordinal.to_bytes(8,"big")).digest()
            rows.append((key,hist.Node.single(ordinal,value)))
            truth.setdefault(key,[]).append((ordinal,value))
            ordinal += 1
        before = model.root
        proof = model.add(rows)
        refs = [(k,n.ref) for k,n in rows]
        assert shared.verify(p,before,refs,proof) == model.root
        for i in range(0,len(rows),4):
            basic.add(rows[i:i+4])
            calls += 1
        assert model.root == basic.root
        if rows and b%19 == 0:
            rejected(shared.verify,p,bytes(32),refs,proof)
            if proof.postings:
                rejected(shared.verify,p,before,refs,replace(proof,postings=proof.postings[:-1]))
            if type(proof.old) is shared.OldPage and type(proof.old.edges) is shared.EdgeCut:
                edge = replace(proof.old.edges,touched=0)
                rejected(shared.verify,p,before,refs,replace(proof,old=replace(proof.old,edges=edge)))
        for key in (rng.choice(keys),0,0x123456):
            low, high = sorted((rng.randrange(ordinal+1),rng.randrange(ordinal+1)))
            for low, high in ((low,high),(0,ordinal)):
                out = tuple(v for v in truth.get(key,()) if low <= v[0] < high)
                for latest in (False,True):
                    evidence = model.open(key,low,high,latest)
                    assert evidence == basic.open(key,low,high,latest)
                    assert routing.read(p,model.root,key,low,high,latest,evidence) == (out[-1:] if latest else out)
                    reads += 1
    return dict(rows=ordinal,old_per_chunk_calls=calls,reads=reads)


if __name__ == "__main__":
    print(run(0x43504354))
