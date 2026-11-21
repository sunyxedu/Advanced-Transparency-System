"""Check adversarial merge orders, authenticated short fragments, original windows and live page counts."""

from dataclasses import replace
from hashlib import sha256
from random import Random

import blocked_postings as bp
from check_vindex_history import rejected
from ct_cold_disclosure import TreeHash
import nested_postings as hist


def audit(head,cap,raw_hash):
    saved=[];pages=[]
    def frag(f):
        if f:
            ps=f.positions()
            assert len(ps)<cap
            bp.check_fragment(f.end,tuple((p,raw_hash(p)) for p in ps))
            saved.extend(ps)
    def tree(n):
        if n.positions is not None:
            assert bp.page(cap,tuple((p,raw_hash(p)) for p in n.positions),False).summary==n.summary
            saved.extend(n.positions);pages.append(len(n.positions))
        else:
            l,r=n.children
            assert bp.avl.branch(l.summary,r.summary)==n.summary
            tree(l);tree(r)
    frag(head.left)
    if head.center: tree(head.center)
    frag(head.right)
    assert all(a<b for a,b in zip(saved,saved[1:])) and len(saved)==head.descriptor.ref(cap).count
    return saved,pages


def run(cap,n,kind):
    rng=Random(175+n)
    positions=[];pos=0
    raw={};hashes={}
    for j in range(n):
        pos+=rng.randrange(1,5);positions.append(pos)
        raw[pos]=b"unmodified original "+j.to_bytes(4,"big")
        hashes[pos]=TreeHash.leaf(raw[pos])
    def seed(ps):
        g=hist.Group()
        for p in ps:g.append(hist.Node.single(p,hashes[p]))
        rs=tuple((p,hashes[p]) for p in ps)
        return bp.receive_source(cap,g.root().ref,rs)
    if kind=="inputs":
        groups=[];i=0
        while i<n:
            length=rng.randint(1,2*cap+3)
            groups.append(seed(positions[i:i+length]));i+=length
    else:
        groups=[seed([p]) for p in positions]
    work=large=sealed=0
    while len(groups)>1:
        if kind=="left": i=0
        elif kind=="right": i=len(groups)-2
        elif kind=="alternating": i=0 if len(groups)%2 else len(groups)-2
        elif kind=="balanced":
            i=min(range(len(groups)-1),key=lambda j:groups[j].descriptor.ref(cap).count+groups[j+1].descriptor.ref(cap).count)
        else: i=rng.randrange(len(groups)-1)
        left,right=groups[i:i+2]
        a,b=left.descriptor.ref(cap),right.descriptor.ref(cap)
        node,proof=bp.combine(cap,left,right,hashes.__getitem__)
        assert bp.verify_merge(cap,a,b,proof)==node.descriptor.ref(cap)
        if n<150 or len(groups)%37==0:
            rejected(bp.verify_merge,cap,b,a,proof)
            if proof.fragments:
                rejected(bp.verify_merge,cap,a,b,replace(proof,fragments=proof.fragments[:-1]))
            if proof.joins:
                rejected(bp.verify_merge,cap,a,b,replace(proof,joins=proof.joins[1:]))
        work+=sum(map(len,proof.fragments))
        large+=int(a.count>=cap and b.count>=cap)
        sealed+=len(proof.joins)
        groups[i:i+2]=[node]
    root=groups[0]
    ps,pages=audit(root,cap,hashes.__getitem__)
    assert ps==positions and large<=n//cap and len(pages)<=2*n//cap
    assert work<=n*(cap.bit_length()+5) and sealed<=30*(n//cap+1)*(n+1).bit_length()
    checks=0
    for _ in range(64):
        lo,hi=sorted((rng.randrange(pos+2),rng.randrange(pos+2)))
        for latest in (False,True):
            w,payload=bp.open_range(cap,root,lo,hi,latest,hashes.__getitem__,raw.__getitem__)
            actual=bp.read_range(cap,root.descriptor.ref(cap),lo,hi,latest,w,payload)
            truth=tuple((p,raw[p]) for p in positions if lo<=p<hi)
            assert actual==(truth[-1:] if latest else truth)
            assert sum(len(v) for v in w.pieces)<=len(actual)+8*cap
            if payload and checks%19==0:
                rejected(bp.read_range,cap,root.descriptor.ref(cap),lo,hi,latest,w,(b"different",*payload[1:]))
            checks+=1
    return checks,len(pages),work,large


if __name__=="__main__":
    output={}
    for cap,n in ((2,63),(8,129),(32,511)):
        for kind in ("left","right","alternating","balanced","random","inputs"):
            output[cap,kind]=run(cap,n,kind)
    print("verified original-window queries",sum(v[0] for v in output.values()))
    print("cap32 final pages / rows reopened during all merges / two-large joins",{k[1]:v[1:] for k,v in output.items() if k[0]==32})
