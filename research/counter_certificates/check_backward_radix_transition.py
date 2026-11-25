"""Check live and retrospective native edit proofs on growing, repeated, adversarial and long-width paths."""

from copy import deepcopy
from hashlib import sha256
from random import Random

from backward_radix_rows import ZERO,digit_layout,recover,vector_path,vector_root
from backward_radix_transition import COL,LiveWriter,archived_transition,verify_assignment


def check(sequence,profile):
    live=LiveWriter(profile)
    saved=[]
    latest={}
    trials=bad=0
    for i,slot in enumerate(sequence):
        body=sha256(i.to_bytes(8,"big")).digest()
        old=live.last
        if old is not None:
            liveproof=live.proof(slot)
            archive=archived_transition(live.bank,len(live.bank),slot,profile,lambda r:saved[r.seq-1])
            assert liveproof==archive
            future,oldval=verify_assignment(old.seq,old.slots,old.root,slot,body,profile,archive)
            assert oldval==latest.get(slot)
            trials+=1
            if i%17==0:
                for target in (0,1,2):
                    copy=deepcopy(archive)
                    if target==0:copy[0][0][3]=ZERO
                    if target==1:copy[0][2].append(ZERO)
                    if target==2:copy.append(copy[-1])
                    try:verify_assignment(old.seq,old.slots,old.root,slot,body,profile,copy)
                    except ValueError:bad+=1
                    else:raise AssertionError("accepted an altered radix edit")
        row,ids=live.append(slot,body,capture=True)
        if old is not None:assert future==row
        saved.append(ids)
        latest[slot]=body
    return trials,bad


if __name__=="__main__":
    rng=Random(3571)
    counts=[0,0]
    for profile in (1,2,9):
        keys=list(range(142))
        order=[0]
        for y in keys[1:]:order.extend((y,rng.randrange(y+1),0))
        order.extend(rng.choices(keys,k=1000))
        result=check(order,profile)
        counts=[a+b for a,b in zip(counts,result)]
    for n in range(1,65):
        values=[sha256(bytes([j])).digest() for j in range(n)]
        root=vector_root(values,COL)
        for j,x in enumerate(values):assert recover(x,j,n,vector_path(values,j,COL),COL)==root
    assert len(digit_layout((1<<64)-1,1))<=16
    print(*counts,"native live edits / rejected alterations; all directory shapes through 64 leaves")
