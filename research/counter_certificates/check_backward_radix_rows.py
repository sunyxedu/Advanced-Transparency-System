"""Compare each emitted row, every old exit and every numeric answer to a direct history scan."""

from copy import deepcopy
from hashlib import sha256
from itertools import product
from random import Random

from backward_radix_rows import ZERO,Writer,body_hash,digit,digit_layout,fields,prove,read,row_hash,vector_root


def scan(bank,row,profile):
    result=[]
    for z,b in digit_layout(row.slots,profile):
        arr=[0]*(1<<b)
        for old in bank[:row.seq-1]:
            if old.slot>>(z+b)==row.slot>>(z+b):
                arr[digit(old.slot,z,b)]=old.seq
        arr[digit(row.slot,z,b)]=0
        result.append(arr)
    return result


def check(sequence,profile,deep):
    w=Writer(profile)
    bank=[]
    materials=[]
    previous={}
    tests=0
    for i,y in enumerate(sequence,1):
        body=sha256(bytes([y])+i.to_bytes(4,"big")).digest()
        row,addresses=w.append(y,body,capture=True)
        bank.append(row)
        materials.append(addresses)
        same=scan(bank,row,profile)
        assert same==addresses
        _,columns=fields(row,bank,profile,same)
        assert row_hash(i,y,row.slots,body,vector_root(columns,b"RdCol001"))==row.root
        previous[y]=body
        targets=range(row.slots+2) if deep or i%13==0 else (y,(i*17)%row.slots)
        for target in targets:
            proof=prove(bank,i,target,profile,lambda r:materials[r.seq-1])
            assert read(i,row.root,target,profile,proof)==previous.get(target)
            assert len(proof)<=len(columns)+1
            tests+=1
            if deep and len(proof)>1:
                bad=deepcopy(proof)
                bad[0][3]=ZERO
                try:read(i,row.root,target,profile,bad)
                except ValueError:pass
                else:raise AssertionError("changed old state accepted")
    return tests


if __name__=="__main__":
    tests=0
    for data in product(range(3),repeat=5):
        if any(x>max((0,*data[:i]))+1 for i,x in enumerate(data)):continue
        tests+=check((0,*data),1,True)
    rng=Random(972)
    for profile in (1,2,4):
        seq=[0]
        for y in range(1,50):
            seq.extend((y,rng.randrange(y+1),rng.randrange(y+1)))
        tests+=check(seq,profile,False)
    assert body_hash(None,None,0,sha256(b"").digest())!=body_hash(b"",None,0,sha256(b"").digest())
    print(tests,"old numeric lookups with independent historical pointer tables")
