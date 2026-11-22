"""Bind an already certified covering terminal to a live ordered root and its authenticated shape."""

from dataclasses import replace

from causal_cover_source import State
import covering_history as cv
import cover_shape_edits as shapes
from ct_cold_disclosure import TreeHash
import flat_sorted_source as flat
from monotone_graph import Reader,field
from packed_digit_runs import require
from pascal_range_index import exact_height
from rank_page_cover import Directory
from vindex_history import digest


def original(claim,base):
    r=Reader(claim)
    require(r.take(8)==b'CVclaim1' and r.number(1)==0 and r.take(32)==base,
            'incorrect original cover bootstrap or authority mode')
    policy=r.take(32)
    epoch,size=r.number(4),r.number(8)
    raw,chain=r.take(32),r.take(32)
    n,w=r.number(4),r.number(4)
    catalogue=r.take(32)
    k=r.number(1)
    require(0<epoch<=size and 1<=w<=2+exact_height(n) and 1<=k<=2,'invalid native cover horizon or references')
    refs=tuple((r.take(32),r.take(32)) for _ in range(k))
    r.done()
    return policy,epoch,size,raw,chain,n,w,catalogue,refs


def normalized(bands):
    require(bands and (bands[0].first,bands[0].lower,bands[0].count,bands[0].digest)==(0,0,0,TreeHash.empty),
            'missing original empty cover')
    require(all(a.size+1==b.first and a.count<b.lower for a,b in zip(bands,bands[1:])),
            'incorrect original chronology in covering descriptors')
    if len(bands)>1 and bands[1].count==1:
        require(bands[1].lower==1,'unexpected original first mapped row')
        return [replace(bands[1],first=0,lower=0),*bands[2:]]
    return list(bands)


def parse(claim,cv_image,base,policy):
    """Parse the journal of a separately verified seed receipt under externally pinned parent identities."""
    r=Reader(claim)
    require(r.take(8)==b'CAseed01' and (r.take(32),r.take(32),r.take(32))==(cv_image,base,policy),
            'different seed schema, covering program, original program or policy')
    cut=flat.Cut.parse(r)
    shape=shapes.Shape.parse(r)
    state=State(cut,shape,r.number(8),r.number(4),r.number(4),r.take(32),r.take(32))
    k=r.number(1)
    require(1<=k<=2 and 0<cut.epoch<=cut.size and shape.count==cut.count and state.first<=cut.size
            and state.lower<=cut.count and exact_height(state.lower)==exact_height(cut.count),'incorrect endorsed seed')
    refs=tuple((r.take(32),r.take(32)) for _ in range(k))
    r.done()
    return state,refs


def make(cv_image,base,parent,covers,live):
    require(digest(cv_image) and digest(base),'invalid seed program identities')
    policy,epoch,size,raw,chain,n,w,root,refs=original(parent,base)
    require(w==len(covers.bands) and covers.catalogue.root()==root and live.head.size==size
            and live.head.count==n and covers.bands[-1].size==size and covers.bands[-1].count==n,
            'different actual cover or live terminal')
    bands=normalized(covers.bands)
    last=bands[-1]
    exact=covers.layouts[-1]
    source_shape=shapes.describe(exact)
    require((exact.count,exact.digest,source_shape.height,source_shape.window)==
            (n,last.digest,last.height,last.hidden),'different terminal data or shape')
    change=shapes.freeze(exact,live)
    count,new_root,shape=shapes.read_freeze(change,n,last.digest,source_shape)
    require((count,new_root)==(live.head.count,live.head.digest) and shape==shapes.describe(live),
            'different live native opening')
    archive=Directory(TreeHash,True)
    for band in bands[:-1]:
        archive.append_leaf(band.leaf())
    history=archive.root()
    current=replace(last,height=shape.height,hidden=shape.window,digest=new_root)
    archive.append_leaf(current.leaf())
    cut=flat.Cut(epoch,size,raw,chain,count,new_root)
    state=State(cut,shape,last.first,last.lower,len(bands)-1,history,archive.root())
    wire=(b'CSinpt01'+cv_image+base+field(parent)+b''.join(b.wire() for b in covers.bands)
          +source_shape.encode()+field(change))
    expected=b'CAseed01'+cv_image+base+policy+state.wire()+bytes([len(refs)])+b''.join(i+s for i,s in refs)
    return wire,expected,state,refs
