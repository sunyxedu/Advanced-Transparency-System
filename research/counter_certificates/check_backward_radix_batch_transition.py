"""Cross-check simultaneous old-head frontiers with sequential updates, growth and true old name windows."""

from copy import deepcopy
from itertools import combinations
from random import Random

from backward_radix_batch_transition import prove_frontier,publish,verify,verify_frontier
from backward_radix_frame import Publisher
import backward_radix_frame_wire as compact
from backward_radix_rows import ZERO,Writer
from backward_radix_transition import LiveWriter
from check_backward_radix_frame import refuses
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode


def numeric():
    trials=bad=0
    for profile in (1,2,64):
        w=LiveWriter(profile)
        slot_values={}
        for epoch,y in enumerate([0,1,2,3,2,4,1,5,0,4,6,7,8,9,3,6]):
            body=TreeHash.leaf(bytes((profile,epoch)))
            old=w.append(y,body)[0]
            slot_values[y]=body
            small=range(min(old.slots,6))
            for length in range(min(len(small),4)+1):
                for targets in combinations(small,length):
                    births=epoch%4 if length%2 else 0
                    wanted=(*targets,*range(old.slots,old.slots+births))
                    changes={s:(slot_values.get(s),TreeHash.leaf(bytes((epoch,s)))) for s in wanted}
                    proof=decode(encode(prove_frontier(w,changes)))
                    actual=verify_frontier(old.seq,old.slots,old.root,changes,profile,proof)
                    control=Writer(profile)
                    for r in w.bank:control.append(r.slot,r.body)
                    for s,(_,v) in changes.items():control.append(s,v)
                    golden=control.last
                    assert actual==(golden.seq,golden.slots,golden.root)
                    if wanted:
                        refuses(verify_frontier,old.seq,old.slots,ZERO,changes,profile,proof)
                        bad+=1
                    trials+=1
    return trials,bad


def service():
    rng=Random(11753)
    pool=[b"",b"p",b"p\0",b"prefix"]+[bytes((ord('A')+i%13,i)) for i in range(170)]
    queries=bad=0
    for profile in (1,2,4,64):
        writer=Publisher(profile)
        sequential=Publisher(profile)
        for e in range(55):
            old=writer.writer.last
            start=writer.ends[-1]
            stop=start+rng.randrange(0,9)
            groups={}
            for p in range(start,stop):
                n=rng.randrange(len(pool)+1) if e in (1,4,8) else rng.randrange(9)
                for name in rng.sample(pool,n):
                    groups.setdefault(name,[]).append(p)
            new,packet=publish(writer,stop,groups)
            compact_hints=decode(encode(compact.pack(groups,packet[0])))
            assert compact.unpack(groups,compact_hints)==packet[0]
            for i in range(3):
                corrupt=compact_hints.copy(); corrupt[i]+=b"x"
                refuses(compact.unpack,groups,corrupt)
                bad+=1
            assert new==sequential.publish(stop,groups)
            assert verify(old.seq,old.slots,old.root,start,stop,groups,profile,decode(encode(packet)))==(
                new.seq,new.slots,new.root)
            for i in range(3):
                changed=deepcopy(packet)
                changed[1][i]+=b"\x01"
                refuses(verify,old.seq,old.slots,old.root,start,stop,groups,profile,changed)
                bad+=1
            if packet[0]:
                changed=deepcopy(packet)
                changed[0][0][1][3]=ZERO
                refuses(verify,old.seq,old.slots,old.root,start,stop,groups,profile,changed)
                bad+=1
            if packet[1][2]:
                changed=deepcopy(packet)
                changed[1][2]=bytes((changed[1][2][0]^1,))+changed[1][2][1:]
                refuses(verify,old.seq,old.slots,old.root,start,stop,groups,profile,changed)
                bad+=1
            queries+=1
    return queries,bad


if __name__=="__main__":
    print("numeric batches/rejections",numeric(),flush=True)
    print("source frames/rejections",service())
