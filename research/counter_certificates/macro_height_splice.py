"""Bounded-work one-level-slack merging of two independently authenticated sorted catalogues."""

from itertools import groupby
from math import isqrt

from catalog_splice_height import endpoint
from ordered_catalog_receipt import _decode, _encode, digest, merge_packet, proposed_packet, verify_merge
from ordered_catalog_splice import Node, aligned_end, assemble, coarsest
from packed_digit_runs import require


def _children(v,on_split):
    require(v.head.n>1 and v.left is not None and v.right is not None, 'missing genuine source children')
    if on_split is not None:
        on_split(v)
    return v.left,v.right


def _leaves(v,on_split):
    todo=[v]
    while todo:
        current=todo.pop()
        if current.head.n==1:
            yield current
        else:
            l,r=_children(current,on_split)
            todo.extend((r,l))


def _run_ends(base):
    ends=[[],[]]
    previous=None
    for side,v in base:
        if side==previous:
            ends[side][-1]=v.head.hi
        else:
            ends[side].append(v.head.hi)
        previous=side
    return ends


def _ordered(a,b):
    i=j=0
    while i<len(a) and j<len(b):
        if a[i][1].head.lo<b[j][1].head.lo:
            require(a[i][1].head.hi<b[j][1].head.lo, 'left macro still straddles a run')
            yield a[i]
            i+=1
        else:
            require(b[j][1].head.hi<a[i][1].head.lo, 'right macro still straddles a run')
            yield b[j]
            j+=1
    yield from a[i:]
    yield from b[j:]


def macro_refine(left,right,base,*,on_split=None):
    """Refine a known coarsest ordered cut. Return its new pieces and explicit slot accounting.

    For equal power-of-two source sizes m and source heights <=log2(m)+1,
    this uses O(sqrt(s*r)) pieces/work, s=2m and r the source-run count.
    Other accepted inputs obtain the checked height, with the actual work reported.
    """
    n=sum(v.head.n for _,v in base)
    require(n>0, 'empty macro refinement')
    height=(n-1).bit_length()+1
    ends=_run_ends(base)
    runs=sum(map(len,ends))
    width=1<<((isqrt(n//runs)).bit_length()-1)
    level=width.bit_length()-1
    slots=(1<<height)//width
    sides=[[],[]]
    macros=dirty=0
    scatter_rows=0
    for side,root in enumerate((left,right)):
        pending=[root] if root is not None else []
        cursor=0
        while pending:
            v=pending.pop()
            if v.head.height>level:
                l,r=_children(v,on_split)
                pending.extend((r,l))
                continue
            macros+=1
            while ends[side][cursor]<v.head.lo:
                cursor+=1
            if v.head.hi<=ends[side][cursor]:
                sides[side].append((side,v,False))
            else:
                dirty+=1
                scatter_rows+=v.head.n
                sides[side].extend((side,x,True) for x in _leaves(v,on_split))
    ordered=list(_ordered(*sides))
    actual=streaks=0
    good=[]
    first=0
    for scatter,group in groupby(ordered,key=lambda x:x[2]):
        length=sum(1 for _ in group)
        if scatter:
            streaks+=1
            actual+=(length+width-1)//width
        else:
            actual+=length
            for i in range(first,first+length-3,4):
                if sum(x[1].head.n for x in ordered[i:i+4])<=3*width:
                    good.append(i)
        first+=length
    deficit=max(0,actual-slots)
    info=dict(runs=runs,macro_width=width,slot_budget=slots,initial_slots=actual,
              source_macros=macros,dirty_macros=dirty,scattered_leaves=scatter_rows,
              scatter_streaks=streaks,good_groups=len(good),deficit=deficit)
    if deficit>len(good):
        info['repair']='all-leaves'
        result=[(side,x) for side,v,_ in ordered for x in _leaves(v,on_split)]
        if macros<=slots:
            require(slots<54*runs and n*n<=27*27*n*runs,'failed four-group counting argument')
    else:
        expand={j for i in good[:deficit] for j in range(i,i+4)}
        info['repair']='four-to-three' if expand else 'fits'
        result=[]
        for i,(side,v,_) in enumerate(ordered):
            if i in expand:
                result.extend((side,x) for x in _leaves(v,on_split))
            else:
                result.append((side,v))
    require(endpoint(result)<=1<<height,'macro output exceeds its declared cap')
    if macros<=slots:
        require(len(result)**2<=27**2*n*runs,'too many components for the compatible macro packing')
    return result,info


def _one(base,height,on_split):
    latest=[0]*(len(base)+1)
    latest[-1]=1<<height
    for i in reversed(range(len(base))):
        width=1<<base[i][1].head.height
        latest[i]=(latest[i+1]//width)*width-width
    prefix=0
    for i,(side,v) in enumerate(base):
        if v.head.n>1 and prefix<latest[i+1]:
            l,r=_children(v,on_split)
            if aligned_end(aligned_end(prefix,l.head.height),r.head.height)<=latest[i+1]:
                return [*base[:i],(side,l),(side,r),*base[i+1:]]
        prefix=aligned_end(prefix,v.head.height)
    return None


def choose(left,right,*,on_split=None):
    """Only old key/ordinal ranges, counts, shapes and actual children are used."""
    base=coarsest(left,right,on_split=on_split)
    n=sum(v.head.n for _,v in base)
    height=(n-1).bit_length()+1 if n else 0
    info=dict(size=n,limit=height,coarsest=len(base))
    if endpoint(base)<=1<<height:
        return base,dict(info,phase='coarsest')
    one=_one(base,height,on_split)
    if one is not None:
        return one,dict(info,phase='one-extra')
    result,detail=macro_refine(left,right,base,on_split=on_split)
    return result,dict(info,**detail,phase='macro')


def certify(left,right):
    visited=set()
    calls=0
    def record(v):
        nonlocal calls
        calls+=1
        visited.add(v)
    pieces,info=choose(left,right,on_split=record)
    output=assemble([v for _,v in pieces])
    proposal=merge_packet(left,right,pieces)
    frontier=set()
    todo=[v for v in (left,right) if v is not None]
    while todo:
        v=todo.pop()
        if v in visited:
            todo.extend((v.left,v.right))
        else:
            frontier.add(v)
    replay=_encode((left,right),frontier)
    info.update(pieces=len(pieces),planner_child_visits=calls,planner_distinct_old_splits=len(visited),
                verified_frontier=len(frontier),height=output.head.height if output else 0,
                close_bytes=len(proposal),replay_bytes=len(replay))
    return output,proposal,replay,info


def verify_cut(pins,wire,*,expected,cap):
    return verify_merge(pins,wire,result=expected,height=cap)


def verify_planner(pins,wire,*,expected):
    require(len(pins)==2,'two independent old roots required')
    data=_decode(pins,wire)
    inputs=[v for v,_ in data]
    visited=set()
    parts,info=choose(*inputs,on_split=visited.add)
    root=assemble([v for _,v in parts])
    require(len(visited)==sum(len(c)-1 for v,c in data if v is not None), 'unused old opening in deterministic replay')
    require(digest(root)==expected,'different independently reproduced one-level layout')
    return digest(root),len(parts),info['phase']


def retained_target(pins,replay,root):
    """Reuse an original term restored by the chosen final assembly, even if the planner inspected it."""
    original=[v for v,_ in _decode(pins,replay)]
    known={}
    for side,source in enumerate(original):
        stack=[source] if source is not None else []
        while stack:
            v=stack.pop()
            known[v.head.digest]=(side,v)
            if v.left is not None:
                stack.extend((v.right,v.left))
    parts=[]
    def bind(v):
        match=known.get(v.head.digest)
        if match is not None:
            parts.append(match)
            return match[1]
        require(v.left is not None and v.right is not None,'output introduced an unbound input')
        return Node(v.head,bind(v.left),bind(v.right))
    target=bind(root) if root is not None else None
    explicit=proposed_packet(*original,parts,target)
    if digest(assemble([v for _,v in parts]))==digest(target):
        implicit=merge_packet(*original,parts)
        if len(implicit)<=len(explicit):
            return implicit,len(parts),'implicit'
    return explicit,len(parts),'explicit'
