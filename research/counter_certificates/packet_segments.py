"""One marker per changed key in a source batch; a successor covers a segment crossing an old pin."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
from ct_semantic_index import bound_leaf,direct_opening
from hash_replay_batch import digest
from packet_runs import Row
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import verify_ordered_window,window


def root(count,tree):
    require(type(count) is int and 2<=count<1<<64 and digest(tree),"invalid multi-occurrence segment")
    return sha256(b"PDSEG001"+pack(">Q",count)+tree).digest()


@dataclass(frozen=True,slots=True)
class Slice:
    count:int
    tree:bytes
    opening:object
    values:tuple


class Segment:
    def __init__(self,key,positions,hashes):
        require(positions and len(positions)==len(hashes) and all(x<y for x,y in zip(positions,positions[1:]))
                and all(type(p) is int and 0<=p<1<<63 for p in positions) and all(map(digest,hashes)),
                "invalid original segment")
        self.positions,self.hashes=tuple(positions),tuple(hashes)
        self.tree=None
        if len(positions)==1:
            self.marker=Row(key,2*positions[0],hashes[0])
        else:
            self.tree=Directory(TreeHash,True)
            for p,h in zip(positions,hashes,strict=True):
                self.tree.append_leaf(bound_leaf(p,h))
            self.marker=Row(key,2*positions[-1]+1,root(len(positions),self.tree.root()))

    def open(self,low,high,latest):
        if self.tree is None:
            return None
        n=len(self.positions)
        op,a,b=direct_opening(self.positions,self.tree.at(n).subroot,low,high,latest)
        return Slice(n,self.tree.root(),op,self.hashes[a:b])


def open_slice(size,marker,low,high,latest,proof):
    last=marker.position//2
    require(last<size and digest(marker.value),"bad source marker")
    if marker.position%2==0:
        require(proof is None,"unexpected singleton opening")
        return ((last,marker.value),) if low<=last<high else ()
    require(type(proof) is Slice and type(proof.values) is tuple and proof.count<=last+1 and
            root(proof.count,proof.tree)==marker.value,"wrong segment count or root")
    values=iter(proof.values)
    got=[]
    def leaf(p):
        h=next(values,None)
        require(p<=last and digest(h),"invalid opened segment row")
        if low<=p<high:
            got.append((p,h))
        return bound_leaf(p,h)
    positions=verify_ordered_window(proof.tree,0,size,low,high,latest,proof.opening,leaf)
    stop=object()
    require(tuple(p for p,_ in got)==positions and next(values,stop) is stop,"extra or missing segment values")
    return tuple(got)


@dataclass(frozen=True,slots=True)
class Window:
    successor:int | None
    main:object
    later:object
    slices:tuple


class Book:
    def __init__(self):
        self.ends,self.segments=[],[]

    def append(self,segment):
        require(not self.ends or self.ends[-1]//2<segment.positions[0],"overlapping original segments")
        self.ends.append(segment.marker.position)
        self.segments.append(segment)

    def evidence(self,size,low,high,latest,open_markers):
        window(0,size,low,high,latest)
        if low==high:
            return Window(None,None,None,())
        first=bisect_left(self.ends,2*low)
        right=bisect_left(self.ends,2*high)
        z=self.ends[right] if right<len(self.ends) else None
        stop=z+1 if z is not None else 2*size
        if latest:
            main=open_markers(2*low,2*high,True)
            later=open_markers(2*high,stop,False) if high<size else None
            picks=self.segments[max(first,right-1):right]
        else:
            main=open_markers(2*low,stop,False)
            later=None
            picks=self.segments[first:right]
        if z is not None:
            picks=[*picks,self.segments[right]]
        return Window(z,main,later,tuple(v.open(low,high,latest) for v in picks))


def query(size,key,low,high,latest,proof,read_markers):
    window(0,size,low,high,latest)
    require(type(proof) is Window and type(proof.slices) is tuple,"invalid segment range")
    if low==high:
        require(proof==Window(None,None,None,()),"unexpected empty range witness")
        return ()
    z=proof.successor
    require(z is None or (type(z) is int and 2*high<=z<2*size),"bad successor ordinal")
    stop=2*size if z is None else z+1
    if latest:
        markers=read_markers(2*low,2*high,True,proof.main)
        if high<size:
            markers+=read_markers(2*high,stop,False,proof.later)
        else:
            require(proof.later is None,"unexpected frontier at the newest endpoint")
    else:
        require(proof.later is None,"unexpected second range proof")
        markers=read_markers(2*low,stop,False,proof.main)
    after=tuple(m.position for m in markers if m.position>=2*high)
    require(after==(() if z is None else (z,)) and len(proof.slices)==len(markers) and
            all(m.key==key for m in markers),"unproved or skipped successor segment")
    result=tuple(pair for m,s in zip(markers,proof.slices,strict=True)
                 for pair in open_slice(size,m,low,high,latest,s))
    require(all(x[0]<y[0] for x,y in zip(result,result[1:])),"unordered verified segment slices")
    return result[-1:] if latest else result
