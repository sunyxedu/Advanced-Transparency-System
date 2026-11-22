"""Exercise original-time boundaries, stale occurrences, gap splits, sparse edits and static recodings."""

from copy import deepcopy
from explicit_validity_path import attach
from hashlib import sha256
from itertools import product
from random import Random

from check_sorted_edit_source import reject
from ct_cold_disclosure import TreeHash
from validity_code_lengths import Weighted,CodeGeometry
from validity_history import History
from validity_step import make,verify
import validity_window_packet as packet


def test():
    raw=[b'a',b'bb',b'ccc',b'dddd',b'e',b'ff',b'g',b'h']
    emits=[[8,12],[],[4,10,12],[8],[4,14],[],[8,10],[4,8]]
    rows=sorted((k,p,TreeHash.leaf(raw[p])) for p,ks in enumerate(emits) for k in ks)
    archive=History(rows)
    weighted=Weighted(archive,len(raw))
    rng=Random(74)
    queries=[(k,l,h,last) for k in range(3,16) for h in range(9) for l in range(h+1) for last in (False,True)]
    value=lambda q:tuple((p,raw[p]) for p in range(q[1],q[2]) if q[0] in emits[p])
    expect=lambda q:value(q)[-1:] if q[3] else value(q)
    checked=0
    for material,shape in [(archive,False),(weighted,weighted.layout)]:
        n=len(material.objects)
        def run(q,v):
            return packet.read(n,material.root,shape,q,v,len(raw))
        for q in [queries,*[rng.sample(queries,50) for _ in range(10)]]:
            obj=packet.build(material,q,raw)
            assert run(q,obj)==tuple(map(expect,q))
            checked+=len(q)
        q=[(8,1,7,False),(9,0,3,False),(14,0,3,True),(4,3,8,True)]
        obj=packet.build(material,q,raw)
        if shape:
            explicit=attach(material,obj)
            assert run(q,explicit)==tuple(map(expect,q))
            changed=deepcopy(explicit);changed[3][1]=bytes([0])+changed[3][1]
            reject(lambda:run(q,changed))
            changed=deepcopy(explicit);changed[3][1]+=bytes([1])
            reject(lambda:run(q,changed))
        for x in range(len(obj[1])):
            wrong=deepcopy(obj)
            wrong[1][x][4]=7 if wrong[1][x][4]!=7 else 5
            reject(lambda:run(q,wrong))
        wrong=deepcopy(obj);wrong[4][0]+=b'x';reject(lambda:run(q,wrong))
        wrong=deepcopy(obj);wrong[2][0][1]+=1;reject(lambda:run(q,wrong))
        wrong=deepcopy(obj);wrong[3]+=bytes(32);reject(lambda:run(q,wrong))
        absent=[(14,0,2,True)]
        early=packet.build(material,absent,raw)
        reject(lambda:run([(14,0,5,True)],early))
        early=packet.build(material,[(8,0,3,True)],raw)
        reject(lambda:run([(8,0,4,True)],early))
        if shape:
            reject(lambda:packet.read(n,material.root,CodeGeometry([1]),q,obj,len(raw)))
    updates=0
    for start,end in product(range(9),repeat=2):
        if end<start:continue
        before=History([v for v in rows if v[1]<start]);after=History([v for v in rows if v[1]<end])
        fresh=[v for v in rows if start<=v[1]<end]
        order=sorted(range(len(fresh)),key=lambda i:(fresh[i][1],i))
        witness,root,d,stats=make(before,start,fresh,order)
        def read(v,old=before.root):
            return verify(len(before.objects),len(before.keys),old,start,fresh,order,v)
        assert read(witness)==(after.root,len(after.keys))==(root,d)
        reject(lambda:read(witness+b'!'))
        if fresh:
            reject(lambda:read(witness,sha256(before.root).digest()))
            broken=bytearray(witness);broken[4:12]=(1<<63).to_bytes(8,'big')
            reject(lambda:read(bytes(broken)))
        updates+=1
    return checked,updates


if __name__=='__main__':print(test())
