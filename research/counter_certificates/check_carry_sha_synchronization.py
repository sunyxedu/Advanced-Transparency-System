"""Exact grammar checks, including a real SHA suffix with two different feasible last record widths."""

from bisect import bisect_left
from hashlib import sha256
from random import Random

from carry_sha_group_cut import Tape,confirmed,open_tape,resolve
from ct_balance_log import route
from nested_postings import Ref
import raw_sha_opening as sha


def checked():
    rng=Random(34597);rows=views=0
    for g in range(1,26):
        for trial in range(8):
            names=[f"k{i:02}".encode() for i in range(g)]
            entries=[]
            for i,k in enumerate(names):
                n=rng.choice([1,1,2,3,4]);a=rng.randrange(300)
                b=a if n==1 else a+n+rng.randrange(16)
                entries.append((route(k),Ref(a,b,n,sha256(f"{g},{trial},{i}".encode()).digest())))
            t=Tape(0,512,entries,names)
            rows+=len(entries)
            for block in range(len(t.bytes)//64+1):
                tail=t.bytes[block*64:]
                if not tail:continue
                known=confirmed(0,512,g,block*64,tail)
                assert (not known or known==entries[-len(known):]) and sha.segment(t.states[block],block,tail,final=True)==t.root
                views+=1
            for asks in ([names[-1]],[names[g//2]],[b"!"],[b"~"],[names[0],b"~"]):
                got=t.choice(asks,suffix=True)[0]
                best=0
                for block in range(1,len(t.bytes)//64+1):
                    tail=t.bytes[64*block:]
                    if not tail:continue
                    known=confirmed(0,512,g,64*block,tail);part=dict(known)
                    if any(k in names and route(k) not in part for k in asks):continue
                    for guard in [None,*names]:
                        try:resolve(asks,guard,known,g)
                        except ValueError:continue
                        best=max(best,block);break
                assert got==best,(g,trial,asks,got,best)
    # Exactly one of the first two actual source records is multi (total byte length 174).
    # The alternate singleton's tag aliases the low byte of last=256, and its position
    # aliases the genuine count=2. Neither byte validity nor total counts synchronizes the tail.
    names=[b"a",b"z"];c=Tape(0,300,[(route(names[0]),Ref(4,4,1,bytes(32))),
                                    (route(names[1]),Ref(1,256,2,bytes(32)))],names)
    assert len(c.bytes)==174 and confirmed(0,300,2,64,c.bytes[64:])==[]
    assert sha.segment(c.states[1],1,c.bytes[64:],final=True)==c.root
    assert c.choice([b"z"],suffix=True)[0]==0
    print("rows",rows,"aligned SHA/true-boundary checks",views,"ambiguous last record correctly fell back to the IV")


if __name__=="__main__":checked()
