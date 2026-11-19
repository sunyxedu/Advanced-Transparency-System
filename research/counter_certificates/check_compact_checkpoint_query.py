"""Round-trip complete, latest and empty byte responses across two terminal layouts and a shared Patricia tree."""

from hashlib import sha256
from io import BytesIO
from itertools import combinations
from random import Random

import cbor2
from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as svc
import compact_checkpoint_query as query
import history_positions
from nested_postings import Ref
import ordered_positions


def run():
    rng = Random(644)
    names = [f"module-{i}.example".encode() for i in range(83)]
    policy = sha256(b"local checked projection").digest()
    models = {mode:svc.Archive(mode,policy) for mode in (4,5,6)}
    raw,labels = [],[]
    for i in range(640):
        raw.append(i.to_bytes(4,"big")+rng.randbytes(i%31))
        labels.append(tuple(rng.choices(names[:4] if i%4 else names,k=i%5)))
    for start in range(0,len(raw),16):
        records,keys = raw[start:start+16],labels[start:start+16]
        manifest,_=cm.make(policy,start,records,keys)
        for model in models.values():
            model.prepare(records,keys,manifest.statement())
    checks = positive = 0
    for _ in range(750):
        pin = rng.randrange(len(raw)+1)
        k = rng.choice([names[0],b"never.present",rng.choice(names)])
        lo,hi=sorted((rng.randrange(pin+1),rng.randrange(pin+1)))
        truth = tuple((i,raw[i]) for i in range(lo,hi) if k in labels[i])
        for latest in (False,True):
            for mode,m in models.items():
                original=m.tree.at(pin).root
                packet=query.encode(m,pin,k,lo,hi,latest)
                result=query.read(m.p,mode,m.state,pin,original,k,lo,hi,latest,packet)
                assert result == (truth[-1:] if latest else truth)
                if checks%79==0:
                    d=cbor2.loads(packet)
                    rejected(query.read,m.p,mode,m.state,pin,bytes(32),k,lo,hi,latest,packet)
                    if d[3]:
                        damaged=[*d[:3],d[3][:-1],*d[4:]]
                        rejected(query.read,m.p,mode,m.state,pin,original,k,lo,hi,latest,cbor2.dumps(damaged))
                    if result:
                        damaged=[*d[:-1],[]]
                        rejected(query.read,m.p,mode,m.state,pin,original,k,lo,hi,latest,cbor2.dumps(damaged))
                    if latest and result:
                        damaged=[*d[:2],None,*d[3:]]
                        rejected(query.read,m.p,mode,m.state,pin,original,k,lo,hi,latest,cbor2.dumps(damaged))
                checks += 1
                positive += bool(result)
    return dict(records=len(raw),checks=checks,positive=positive)


def ordinals():
    cases = 0
    for n in range(13):
        for k in range(n+1):
            for positions in combinations(range(83,83+n),k):
                data = ordered_positions.encode(83,83+n,positions)
                assert ordered_positions.decode(83,83+n,k,data) == positions
                if data:
                    rejected(ordered_positions.decode,83,83+n,k,data[:-1])
                cases += 1
    rng = Random(53)
    for n in (1,2,17,700):
        values=sorted({rng.getrandbits(63) for _ in range(n)})
        encoded=ordered_positions.encode(0,1 << 63,values)
        assert ordered_positions.decode(0,1 << 63,len(values),encoded) == tuple(values)
    return cases


def bounded_ordinals():
    checks = dense = 0
    observed = {}
    for mask in range(1 << 8):
        all_positions = [j for j in range(8) if mask & (1 << j)]
        for cuts in ((8,), (2,6,8), (1,3,4,7,8)):
            blocks = []
            start = 0
            for end in cuts:
                points = [j for j in all_positions if start<=j<end]
                if points:
                    blocks.append(Ref(points[0],points[-1],len(points),bytes(32)))
                start = end
            for lo in range(9):
                for hi in range(lo,9):
                    positions = tuple(i for i in all_positions if lo<=i<hi)
                    data = history_positions.encode(blocks,lo,hi,positions)
                    stream = BytesIO(data+b"tail")
                    assert history_positions.decode(blocks,lo,hi,len(positions),stream)==positions and stream.read()==b"tail"
                    key=(tuple(blocks),lo,hi,len(positions),data)
                    assert observed.setdefault(key,positions)==positions
                    if len(positions)==hi-lo:
                        assert not data
                        dense+=1
                    if data:
                        rejected(history_positions.decode,blocks,lo,hi,len(positions),BytesIO(data[:-1]))
                    checks+=1
    top=1 << 64
    roots=[Ref(0,top-1,3,bytes(32))]
    for middle in (1,top//2,top-2):
        initial=(0,middle,top-1)
        data=history_positions.encode(roots,0,top,initial)
        assert history_positions.decode(roots,0,top,3,BytesIO(data))==initial
    return dict(windows=checks,dense_zero_bytes=dense)


if __name__ == "__main__":
    print(ordinals(),bounded_ordinals(),run())
