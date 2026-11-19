"""Check the two-parameter routing budget, duplicate-opening staircase and large fanout over small terminals."""

from hashlib import sha256,shake_256
from math import isqrt
from random import Random

import balanced_history as bh
import checkpoint_buffer as buf
import nested_postings as hist


def optimum(h,w,tag):
    assert h>=2 and w>=h and tag>0
    scores=[]
    # Beyond sqrt(h)+2 the depth decreases by at most one per extra bit.
    for bits in range(2,min(h,(w.bit_length()-1)//4,isqrt(h)+3)+1):
        g=1<<bits
        if g**4>w or g*(tag+1)>w or g*bits>w:
            continue
        depth=1+(h+bits-2)//(bits-1)
        scores.append((depth+bits,bits,depth))
    return min(scores) if scores else None


def bounds():
    cases=[]
    for exp in (8,12,16,20):
        h=1<<exp
        for log_w in (exp,2*isqrt(h),h):
            w=1<<log_w
            t=log_w**2
            pick=optimum(h,w,t)
            if pick is None:
                continue
            # Avoid constructing gigantic tables: only compute the exact discrete rank/duplicate budget.
            score,bits,depth=pick
            assert bits>=2 and depth>=h/bits and score>=2*isqrt(h)-1
            cases.append((h,log_w,bits,score))
    return cases


def repeated(width,bits):
    count=1<<bits
    tag=min(width//count-1,64)
    p=bh.Profile(width,bits,count,tag,4)
    names=[int.from_bytes(shake_256(b"ordinary-name"+i.to_bytes(4,"big")).digest(width//8),"big") for i in range(count//2)]
    assert len({k >> (width-tag) for k in names})==len(names)
    lane=buf.Archive(p,Random(419))
    checked=0
    for i,k in enumerate(names+names[:-1]):
        value=hist.Node.single(i,sha256(i.to_bytes(4,"big")).digest())
        before=lane.state
        step=lane.advance([(k,value)])
        assert buf.advance(p,before,[(k,value.ref)],step)==lane.state
        if i>=len(names):
            op=step.steps[0]
            assert op.change is None and len(op.admission.candidates.siblings)>=bits-1
            checked+=len(op.admission.candidates.siblings)
    assert checked>=(count//2-1)*(bits-1)
    return count,checked


def large_chunks():
    width,bits,g=4096,3,8
    p=bh.Profile(width,bits,g,128,4)
    arc=bh.Archive(p,Random(423))
    names=[int.from_bytes(shake_256(b"full-key"+i.to_bytes(4,"big")).digest(width//8),"big") for i in range(513)]
    records={}
    checked=0
    for i,items in enumerate((names[:450],names[450:],names[::2],names[1::3],names[:1],names[-3:],names[::7])):
        leaf=sha256(i.to_bytes(4,"big")).digest()
        atom=hist.Node.single(i,leaf)
        rows=[(k,atom) for k in items]
        before=arc.root
        update=arc.add(rows)
        assert bh.verify(p,before,[(k,atom.ref) for k in items],update)==arc.root
        for k in items:
            records.setdefault(k,[]).append((i,leaf))
        for key in (0,*names[::11],names[-1]):
            for lo,hi in ((0,i+1),(i,i+1),(0,i),(i,i)):
                truth=tuple(v for v in records.get(key,()) if lo<=v[0]<hi)
                for latest in (False,True):
                    q=arc.open(key,lo,hi,latest)
                    assert bh.read(p,arc.root,key,lo,hi,latest,q)==(truth[-1:] if latest else truth)
                    checked+=1
    assert arc.top.rank>=2
    return checked,arc.top.rank


if __name__=="__main__":
    print(dict(parameters=bounds(),repeat_siblings=[repeated(4096,5),repeated(8192,6)],
               large_packets=large_chunks()))
