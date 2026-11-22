"""Check old live event/gap cells, apply a batch, and extend the same weighted native root."""

from bisect import bisect_left
from dataclasses import replace
from itertools import groupby
from struct import pack

from age_biased_catalogue import geometry
from monotone_graph import Reader,field
from packed_digit_runs import require
from single_successor_index import K0,key_step,ke
from validity_history import Event,Gap
from weighted_group_dictionary import branch


def opening(i,v):
    require(not v.until,'historical state is already closed')
    if isinstance(v,Event):
        return pack('>QB',i,1)+ke(v.key)+pack('>Q',v.pos)+v.state
    flags=int(v.low is not None)|2*int(v.high is not None)
    return (pack('>QBB',i,0,flags)+(b'' if v.low is None else ke(v.low))+
            (b'' if v.high is None else ke(v.high))+pack('>Q',v.start))


def cell(r,old_size):
    i=r.number(8)
    tag=r.number(1)
    if tag==1:
        k=r.number(32);pos=r.number(8);state=r.take(32)
        require(pos<old_size,'stale source terminal beyond boundary')
        return i,Event(k,pos,0,state)
    require(tag==0,'invalid live certificate')
    flags=r.number(1);require(flags<=3,'invalid gap sides')
    lo=r.number(32) if flags&1 else None
    hi=r.number(32) if flags&2 else None
    t=r.number(8)
    require(t<=old_size and (lo is None or hi is None or lo<hi),'wrong old gap')
    return i,Gap(lo,hi,t,0)


def derive(old_n,old_distinct,old_size,rows,order,anchors,lookups):
    """The caller independently validates the full normalized incoming stream and chronology."""
    keys=[k for k,_,_ in rows]
    distinct=list(dict.fromkeys(keys))
    require(len(set(distinct))==len(lookups) and all(a<b for a,b in zip(distinct,distinct[1:]))
            and set(lookups)==set(range(len(anchors))),'incomplete or unsorted changed keys')
    originals=dict(anchors)
    require(list(originals)==sorted(originals) and len(originals)==len(anchors)
            and all(i<old_n for i in originals),'invalid old certificate addresses')
    now={};after={};fresh_groups={};initial={}
    for k,which in zip(distinct,lookups,strict=True):
        i,obj=anchors[which]
        if isinstance(obj,Event):
            require(obj.key==k,'unrelated old occurrence');now[k]=i
        else:
            require((obj.low is None or obj.low<k) and (obj.high is None or k<obj.high)
                    and after.setdefault(obj.low,i)==i,'key outside certified insertion gap')
            fresh_groups.setdefault(i,[]).append(k)
            initial[k]=i
    # Find each new key's two neighbors when it first appears, confined to its certified original gap.
    left={};right={}
    for i,vals in fresh_groups.items():
        gap=originals[i]
        for j,k in enumerate(vals):
            left[k]=vals[j-1] if j else gap.low
            right[k]=vals[j+1] if j+1<len(vals) else gap.high
    births=[];seen=set()
    for row in order:
        k=keys[row]
        if k in initial and k not in seen:
            births.append(k);seen.add(k)
    neighbors={}
    for k in reversed(births):
        l,r=left[k],right[k]
        neighbors[k]=l,r
        if l in initial and initial[l]==initial[k]:right[l]=r
        if r in initial and initial[r]==initial[k]:left[r]=l
    patches={};added=[]
    def close(i,t):
        if i<old_n:
            obj=originals[i]
            require(i not in patches,'old record closed twice')
            patches[i]=replace(obj,until=t)
        else:
            obj=added[i-old_n]
            require(not obj.until,'new record closed twice')
            added[i-old_n]=replace(obj,until=t)
        return obj
    previous=None
    for i in order:
        k,p,raw=rows[i]
        require(p>=old_size and (previous is None or previous<(p,k)),'wrong new source chronology')
        previous=p,k
        new_key=k not in now
        if new_key:prev,before=0,K0
        else:
            old=close(now[k],p+1)
            require(isinstance(old,Event) and old.key==k and old.pos<p,'inconsistent old event')
            prev,before=old.pos+1,old.state
        now[k]=old_n+len(added)
        added.append(Event(k,p,0,key_step(prev,before,p,raw)))
        if new_key:
            l,r=neighbors[k]
            gap=close(after[l],p+1)
            require(isinstance(gap,Gap) and (gap.low,gap.high)==(l,r),'wrong lexical split')
            for a,b in ((l,k),(k,r)):
                after[a]=old_n+len(added);added.append(Gap(a,b,p+1,0))
    require(len(patches)==len(anchors),'incomplete original edit')
    return patches,added,old_distinct+len(initial)


def overlay(old_n,old_root,originals,patches,added,sibling,*,scheme=geometry,leaf=None):
    if not added and not patches:
        return old_root
    changed=sorted(patches)
    g=scheme(old_n+len(added))
    hashed=(lambda v:v.digest()) if leaf is None else leaf
    def visit(i,j,lo,hi):
        if j<=old_n and lo==hi:
            h=old_root if (i,j)==(0,old_n) else sibling(i,j)
            return j-i,h,h
        if j==i+1:
            if i<old_n:return 1,hashed(originals[i]),hashed(patches[i])
            return 0,None,hashed(added[i-old_n])
        m=g.split(i,j);p=bisect_left(changed,m,lo,hi)
        a,x,xx=visit(i,m,lo,p);b,y,yy=visit(m,j,p,hi)
        old=branch(a,x,b,y) if a and b else x if a else y
        return a+b,old,branch(m-i,xx,j-m,yy)
    size,found,current=visit(0,g.count,0,len(changed))
    require(size==old_n and found==old_root,'different prior validity root')
    return current


def make(old,old_size,rows,order):
    touched=sorted({k for k,p,h in rows})
    picks=[old.find(k,old_size)[0] for k in touched]
    args=(old.objects,len(old.keys),old_size,rows,order,picks,old.root,lambda a,b:old.tree.values[a,b])
    wire,root,d,stats,_,_=make_sparse(*args)
    return wire,root,d,stats


def make_sparse(objects,distinct,old_size,rows,order,picks,old_root,sibling):
    n=len(objects)
    ids=sorted(set(picks));numbers={x:i for i,x in enumerate(ids)}
    look=[numbers[i] for i in picks]
    anchors=[(i,objects[i]) for i in ids]
    patches,added,d=derive(n,distinct,old_size,rows,order,anchors,look)
    hidden=[]
    def get(a,b):
        v=sibling(a,b);hidden.append(v);return v
    root=overlay(n,old_root,dict(anchors),patches,added,get)
    wire=(pack('>I',len(anchors))+b''.join(opening(i,v) for i,v in anchors)+b''.join(pack('>I',x) for x in look)
          +field(b''.join(hidden) or None))
    stats=dict(new_objects=len(added),old_cells=len(anchors),old_frontier=len(hidden),private_update_bytes=len(wire))
    return wire,root,d,stats,patches,added


def verify(old_n,old_d,old_root,old_size,rows,order,wire):
    r=Reader(wire)
    anchors=[cell(r,old_size) for _ in range(r.number(4))]
    lookups=[r.number(4) for k,vs in groupby(rows,key=lambda x:x[0])]
    patches,added,d=derive(old_n,old_d,old_size,rows,order,anchors,lookups)
    hashes=Reader(r.take(r.number(4)));r.done()
    new=overlay(old_n,old_root,dict(anchors),patches,added,lambda i,j:hashes.take(32))
    hashes.done()
    return new,d
