"""Exercise simultaneous changes to new names, old postings and replaced literal gap endpoints."""

from copy import deepcopy
from random import Random

from backward_radix_frame import Publisher,verify_frame
from backward_radix_joint import check,make
from backward_radix_rows import ZERO
from backward_radix_service import read_window
import external_prefix_caps as cbor


def refuses(fn,*args):
    try:fn(*args)
    except (ValueError,TypeError,IndexError):return
    raise AssertionError("changed radix statement accepted")


def main():
    rng=Random(11652)
    names=[i.to_bytes(2,"big") for i in range(32)]+[b"",b"p",b"prefix",b"p\0"]
    cuts=asks=bad=0
    for profile in (1,2,9):
        archive=Publisher(profile,capture=True)
        base=0
        truth={}
        for e in range(1,38):
            end=base+rng.randrange(8)
            groups={}
            for pos in range(base,end):
                for k in rng.sample(names,rng.randrange(5)):
                    groups.setdefault(k,[]).append(pos)
                    truth.setdefault(k,[]).append(pos)
            old=archive.writer.last
            new,p=archive.certified_frame(end,groups)
            assert verify_frame(old.seq,old.slots,old.root,base,end,groups,profile,cbor.decode(cbor.encode(p)))==(
                new.seq,new.slots,new.root)
            cuts+=1
            if p[0]:
                corrupt=deepcopy(p);corrupt[0][0][1][1]=b"arbitrary"
                refuses(verify_frame,old.seq,old.slots,old.root,base,end,groups,profile,corrupt)
                corrupt=deepcopy(p);corrupt[1].pop()
                refuses(verify_frame,old.seq,old.slots,old.root,base,end,groups,profile,corrupt)
                bad+=2
            for qs in ([b"missing"],rng.sample(names,5),[*names,b"p1",b"\xff",b"missing"]):
                packet=cbor.decode(cbor.encode(make(archive,e,qs)))
                output=check(new.seq,new.root,qs,profile,packet)
                for k in qs:
                    if k in truth:assert output[k]==archive.postings[archive.ids[k]].root()
                    else:assert output[k] is None
                refuses(check,new.seq,ZERO,qs,profile,packet)
                changed=deepcopy(packet);changed[3]+=b"\x00"
                refuses(check,new.seq,new.root,qs,profile,changed)
                asks+=len(qs);bad+=2
            key=rng.choice(names)
            packet=archive.window(e,key,base,end,False)
            assert read_window(new.seq,new.root,end,key,base,end,False,profile,packet)==tuple(
                pos for pos in truth.get(key,[]) if pos>=base)
            base=end
    print(cuts,"raw epochs,",asks,"joint literal answers,",bad,"altered proofs rejected")


if __name__=="__main__":main()
