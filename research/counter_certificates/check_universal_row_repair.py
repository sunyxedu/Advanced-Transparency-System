"""Verify variable-length public sheets for heterogeneous readers, known holes and unknown substitutions."""

from random import Random
import json
from universal_row_repair import *


def check():
    rng=Random(411);cases=0;known=0
    for n in (1,3,7,24,65,164):
        true=[rng.randbytes(rng.randrange(22)) for _ in range(n)]
        vec=BlobSheets(1024);vec.add(true[:n//2]);vec.add(true[n//2:])
        originals=[rng.randbytes(32) for _ in range(n)];originals[0]=bytes([255])*32
        labels=[[b'a',str(i).encode()] for i in range(n)]
        tables=RepairStore(1024);tables.append(originals,labels)
        all_words=sum(len(symbols(v)) for v in true)
        for e in range(min(n,5)+1):
            for z in range(min(n-e,4)+1):
                indices=rng.sample(range(n),e+z);holes=indices[:e];guess=true.copy()
                for p in indices:guess[p]=rng.randbytes(rng.randrange(22))
                t=sum(len(symbols(true[i])) for i in indices)
                published=vec.sheet(n,location=e+2*z,lanes=5,payload=t)
                for lanes in (1,5):
                    data,work=decoded_bytes(guess,holes,z,published['tags'][:lanes],published['payload'])
                    assert data==true and work['payload_words']<=t;cases+=1
                if z==0:
                    data,_=decoded_bytes(guess,holes,0,[],published['payload'],known_lengths=list(map(len,true)))
                    assert data==true;known+=1
                src=tables.publish(n,erasures=e,errors=z,lanes=2,payload=0,raw=e)
                digest=originals.copy()
                for i in holes:digest[i]=None
                assert decoded_raw(digest,src['raw'])==originals
    return dict(error_erasure_lanes=cases,known_length_erasure_sets=known)


if __name__=='__main__':print(json.dumps(check()))
