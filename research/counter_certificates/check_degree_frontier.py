"""Verify uniform query weights and full-key histories across different recursion depths."""

from fractions import Fraction
from hashlib import shake_256
from random import Random

import balanced_history as balanced
from check_repeat_directory import atom
from repeat_directory import degree_profile


def budgets():
    checked=0
    most=Fraction(0)
    for h in (*range(2,257),*(2**j for j in range(9,32))):
        for k in {*range(2,19),h,h+1,max(2,h//3)}:
            g=h
            weight=Fraction(1)
            all_inputs=1
            total=1
            while True:
                weight*=Fraction(g+1,g-1)
                if g<=5:
                    break
                child=(g+k-1)//k+1
                # L >= 2*(2^(child-1))^(d-1) leaves, at least eight settled keys per leaf.
                d=1+(g-4)//(child-1)
                assert 1<=d<=k
                all_inputs*=d
                total+=all_inputs
                assert (child-3)*k<=g-3
                g=child
            assert total<=4*h and weight<=12
            most=max(most,weight)
            checked+=1
    return checked,str(most)


def histories():
    w=4096
    keys=[int.from_bytes(shake_256(b"source-range"+i.to_bytes(2,"big")).digest(w//8),"big") for i in range(248)]
    keys.extend(range(17))
    checks=0
    for k in (2,3,5,16):
        p=degree_profile(w,7,30,batch_repeats=True,reduction=k)
        assert p.child.bits==(7+k-1)//k+1
        arc=balanced.Archive(p,Random(517))
        rng=Random(143)
        seen={}
        for i in range(150):
            packet=rng.sample(keys,rng.choice((1,3,5,16,53))) if i%19<12 else [keys[i%3]]
            n=atom(i)
            old=arc.root
            op=arc.add([(key,n) for key in packet])
            assert balanced.verify(p,old,[(key,n.ref) for key in packet],op)==arc.root
            for key in packet:
                seen.setdefault(key,[]).append(i)
            for key in (packet[0],keys[-1],42):
                for latest in (False,True):
                    lo=i//4
                    proof=arc.open(key,lo,i+1,latest)
                    got=balanced.read(p,arc.root,key,lo,i+1,latest,proof)
                    truth=tuple(j for j in seen.get(key,()) if lo<=j<=i)
                    assert tuple(j for j,_ in got)==(truth[-1:] if latest else truth)
                    checks+=1
    return checks


if __name__=="__main__":
    print("uniform schedules and largest query-weight multiplier",budgets(),flush=True)
    print("detached historical checks",histories(),flush=True)
