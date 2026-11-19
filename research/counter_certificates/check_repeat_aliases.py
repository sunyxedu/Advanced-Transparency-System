"""Exhaustively charge false first admissions on fixed streams and verify independent public tag parameters."""

from fractions import Fraction
from hashlib import sha256
from itertools import product
from random import Random

import balanced_history as balanced
from check_repeat_directory import atom
from check_vindex_history import rejected
from repeat_directory import degree_profile,degree_salts


def split(stream, width, tag_bits, salt, capacity):
    routed=[]
    false=0
    distinct=[]
    mask=(1<<width)-1
    for start in range(0,len(stream),capacity):
        keys,tags=set(),set()
        for key in stream[start:start+capacity]:
            tag=(key*salt&mask)>>(width-tag_bits)
            if tag in tags:
                routed.append(key)
                false+=key not in keys
            tags.add(tag)
            keys.add(key)
        distinct.append(len(keys))
    assert len(routed)==len(stream)-sum(distinct)+false
    return tuple(routed),false


def enumerated():
    w,t=5,2
    salts=range(1,1<<w,2)
    outcomes=0
    for pattern in product((0,1,9),repeat=4):
        stream=pattern+tuple(reversed(pattern))+pattern[:2]
        first=second=alias1=alias2=0
        for a in salts:
            middle,f=split(stream,w,t,a,4)
            first+=len(middle)
            alias1+=f
            for b in salts:
                inner,f=split(middle,w,t,b,3)
                second+=len(inner)
                alias2+=f
                outcomes+=1
        n=len(salts)
        assert Fraction(alias1,n)<=Fraction(3*len(stream),1<<t)
        assert Fraction(alias2,n*n)<=Fraction(2*first,n*(1<<t))
        assert Fraction(second,n*n)<=len(stream)*(1+Fraction(3,1<<t))*(1+Fraction(2,1<<t))
    return outcomes


def genuine():
    w=2048
    ks=list(range(174))
    seq_rng=Random(187)
    stream=[seq_rng.sample(ks,seq_rng.choice((1,1,3,12,23))) for _ in range(85)]
    roots=[]
    checks=0
    for seed in range(8):
        salts=degree_salts(w,6,rng=Random(seed))
        config=dict(salts=salts) if seed<6 else dict(hash_seed=sha256(bytes([seed])).digest())
        p=degree_profile(w,6,30,batch_repeats=True,**config)
        if seed>=6:
            assert p.tag_domain!=p.child.tag_domain
            assert any(p.micro_tag(ks[i])!=p.child.micro_tag(ks[i]) for i in range(12))
        arc=balanced.Archive(p,Random(267))
        oracle={}
        for i,keys in enumerate(stream):
            n=atom(i)
            before=arc.root
            op=arc.add([(k,n) for k in keys])
            assert balanced.verify(p,before,[(k,n.ref) for k in keys],op)==arc.root
            for k in keys:
                oracle.setdefault(k,[]).append(i)
            for k in (keys[0],173,191):
                proof=arc.open(k,0,i+1,False)
                answer=balanced.read(p,arc.root,k,0,i+1,False,proof)
                assert tuple(j for j,_ in answer)==tuple(oracle.get(k,()))
                checks+=1
        other_config=dict(salts=(salts[0]^2,salts[1])) if seed<6 else dict(hash_seed=bytes(32))
        other=degree_profile(w,6,30,batch_repeats=True,**other_config)
        rejected(balanced.read,other,arc.root,0,0,len(stream),False,arc.open(0,0,len(stream),False))
        roots.append(arc.root)
    assert len(set(roots))==8
    return checks


if __name__=="__main__":
    print("independent odd-multiplier pairs and fixed streams",enumerated(),flush=True)
    print("historical checks under salted routing",genuine(),flush=True)
