"""A packed ready-count scheduler and a shared authenticated cut of only the changed digits."""

from dataclasses import dataclass
from functools import lru_cache

import bitmap_merkle as bm
import packet_cups as cups
import packet_directory as pd
from packed_digit_runs import require


def stride(arity):
    return (2*arity.bit_length()+3).bit_length()+1


@lru_cache(maxsize=None)
def lanes(arity):
    w=stride(arity)
    repeat=((1 << (w*arity))-1)//((1<<w)-1)
    guard=1<<(w-1)
    return w,guard,repeat,guard*repeat


def count_at(counts,slot,arity):
    w,g,_,_=lanes(arity)
    return (counts>>(slot*w)) & (g-1)


AUTO=object()


def decide(arity,limit,packed,entries,fragments,suggested=AUTO):
    w,g,repeat,guards=lanes(arity)
    require(type(packed) is int and 0<=packed<1<<(w*arity) and not packed & guards,
            "invalid ready-count lanes")
    for s,c in entries.items():
        require(count_at(packed,s,arity)==len(c.ready) and len(c.ready)<=2*arity.bit_length()+1,
                "old ready count differs from selected cell")
    counts=packed
    fresh=[]
    for s,rows in fragments:
        old=entries.get(s,pd.EMPTY_CELL)
        if len(rows)+old.queue.size >= limit:
            require(len(old.ready)+1 < g,"full-count overflow")
            counts += 1 << (w*s)
            if not old.ready:
                fresh.append((old.queue.size,s))
    if not counts:
        require(suggested is AUTO or suggested is None,"unexpected drain")
        return None,counts
    def at_most(z):
        return (repeat*(g+z)-counts)&guards
    if suggested is AUTO:
        lo,hi=1,g-1
        while lo<hi:
            mid=(lo+hi)//2
            if at_most(mid)==guards:
                hi=mid
            else:
                lo=mid+1
        max_count=lo
    else:
        require(type(suggested) is int and 0<=suggested<arity,"invalid chosen digit")
        max_count=count_at(counts,suggested,arity)
        require(max_count>0 and at_most(max_count)==guards,"not a maximal ready count")
    if max_count==1 and fresh:
        chosen=min(fresh)[1]
    else:
        tied=guards ^ at_most(max_count-1)
        chosen=((tied & -tied).bit_length()-1)//w
    require(suggested is AUTO or chosen==suggested,"incorrect maximum tie-break")
    return chosen,counts-(1<<(w*chosen))


def touched(fragments,chosen):
    out=sum(1<<s for s,_ in fragments)
    return out if chosen is None else out | (1<<chosen)


@dataclass(frozen=True,slots=True)
class Plan:
    bitmap: int
    counts: int
    chosen: int | None
    entries: tuple
    siblings: tuple
    edit_mask: int
    new_counts: int


@dataclass(frozen=True,slots=True)
class Batch:
    bitmap: int
    counts: int
    chosen: int | None
    old: tuple
    siblings: tuple
    carries: tuple
    merge: object
    child: object


def native_cut(node,fragments,arity,limit):
    old={s:node.cell(s) for s,_ in fragments if s in node.queues}
    bitmap,packed=node.header.bitmap,node.header.counts
    chosen,new_counts=decide(arity,limit,packed,old,fragments)
    if chosen is not None and chosen not in old and chosen in node.queues:
        old[chosen]=node.cell(chosen)
    edited=touched(fragments,chosen)
    cut=bm.prove(node.tree,edited)
    return Plan(bitmap,packed,chosen,tuple(sorted(old.items())),cut.siblings,edited,new_counts)


def install(node,plan,fragments,carries,merge,child):
    for s in bm.iter_slots(plan.edit_mask):
        node.tree=bm.put(node.tree,s,node.cell(s).seal())
    node.header=pd.Header(plan.bitmap|plan.edit_mask,bm.root(node.tree),plan.new_counts)
    proof=Batch(plan.bitmap,plan.counts,plan.chosen,tuple(c for _,c in plan.entries),
                plan.siblings,carries,merge,child)
    return node.header.root(),proof


def process_page(profile,level,root,packet,proof,deliver):
    arity,limit=profile.arity(level),profile.geometry.limit
    require(type(proof) is Batch and type(proof.bitmap) is int and 0<=proof.bitmap<1<<arity and
            type(proof.old) is tuple and type(proof.siblings) is tuple and type(proof.carries) is tuple,
            "invalid sparse scheduled page")
    fragments=sorted(pd.partition(profile,level,packet).items())
    require(len(proof.carries)==len(fragments) and (proof.chosen is None or
            type(proof.chosen) is int and 0<=proof.chosen<arity),"wrong changed packet digits")
    edited=touched(fragments,proof.chosen)
    selected=proof.bitmap & edited
    require(len(proof.old)==selected.bit_count(),"missing changed old cell")
    entries=dict(zip(bm.iter_slots(selected),proof.old,strict=True))
    for c in entries.values():
        require(type(c) is pd.Cell and (c.queue.size or c.ready or c.target!=pd.NO_TARGET),
                "wrong existing cell")
        c.queue.check(limit)
    chosen,new_counts=decide(arity,limit,proof.counts,entries,fragments,proof.chosen)
    before={s:c.seal() for s,c in entries.items()}
    new=cups.apply_cells(profile,entries,fragments,proof,chosen,deliver)
    for s,c in new.items():
        require(len(c.ready)==count_at(new_counts,s,arity) and len(c.ready)<=2*arity.bit_length()+1,
                "bad resulting packet count")
    after={s:c.seal() for s,c in new.items()}
    a,b=bm.roots(proof.bitmap,edited,before,after,proof.siblings)
    require(pd.Header(proof.bitmap,a,proof.counts).root()==root,"changed cells not bound to old page")
    return pd.Header(proof.bitmap|edited,b,new_counts).root()
