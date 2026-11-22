"""Authenticate a suffix of an original grouped issuance; a verified first name bounds earlier source keys."""

from bisect import bisect_left
from dataclasses import dataclass, replace
from functools import cached_property

from causal_graph_cells import emit, finish, frame_seed
import compact_manifest_projection as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes, varint
from monotone_graph import Reader
from packed_digit_runs import require
import registered_rows
from selective_manifest_frame import Opened, _read_rows, _rows, cut_bounds, cut_header
from vindex_history import uint


def distances(n, numerator=1, denominator=1):
    """Fewest explicitly retained chain states with forward replay <= floor(r*numerator/denominator)."""
    require(uint(n) and uint(numerator) and uint(denominator) and denominator>0, "invalid chain replay budget")
    result=[]
    first=1
    while first<=n:
        stop=min(n,first+first*numerator//denominator)
        result.append(stop)
        first=stop+1
    return tuple(result)


def _advance(state, rows):
    for k,ref in rows:
        state=emit(state,k,ref.first,TreeHash.leaf(ref.encode()))
    return state


def _bounds(source,views,i):
    require(isinstance(source,registered_rows.VerifiedGroupSource) and uint(i) and i>0 and i in views and i-1 in views,
            "a temporal suffix needs the two authenticated original grouped issuances")
    old,new=views[i-1].cut,views[i].cut
    require(0<=new.events-old.events<1<<24 and 0<new.size-old.size<=1<<20, "incorrect grouped release")
    return old,new


@dataclass(frozen=True)
class Suffix:
    frame: Opened
    complete: bool
    first_name: bytes | None

    @cached_property
    def routed(self):
        return frozenset(k for k,_ in self.frame.rows)

    def excludes(self, name):
        """Positive row uniqueness is independent of the authenticated frontier in raw name order."""
        key=route(name)
        return (self.complete or self.first_name is not None and name>=self.first_name) and key not in self.routed


class Archive:
    def __init__(self,source,views,i,m,names,*,numerator=1,denominator=1):
        old,new=_bounds(source,views,i)
        n=len(m.rows)
        require(n==new.events-old.events and m.base==old.size and m.base+m.count==new.size
                and len(names)==n and all(route(name)==k for name,(k,_) in zip(names,m.rows,strict=True))
                and all(a<b for a,b in zip(names,names[1:])), "different original preimage order")
        self.m,self.names,self.i=m,tuple(names),i
        self.distances=distances(n,numerator,denominator)
        self.anchors={}
        at=set(self.distances)|{n}
        self.seed=value=frame_seed(source[0].scope,i,old,new)
        for j,row in enumerate(m.rows):
            if n-j in at:
                self.anchors[n-j]=value
            value=_advance(value,(row,))
        require(finish(value)==new.tape,"original rows do not open their end-of-frame state")

    def prove(self, length, public_names, payloads, *, extra=None, positions=None, required=(), name_guard=True,
              single_cut=False):
        m=self.m
        n=len(m.rows)
        require(0<length<=n, "invalid source suffix length")
        names=tuple(public_names)
        out=bytearray((b"SWtail02"+cut_header(m) if single_cut else b"SWtail01")+varint(length))
        if length<n:
            d=self.distances[bisect_left(self.distances,length)]
            out.extend(_advance(self.anchors[d],m.rows[n-d:n-length]))
            if name_guard:
                first=self.names[n-length]
                try:
                    j=names.index(first)
                except ValueError:
                    out.extend(varint(1)+varint(len(first))+first)
                else:
                    out.extend(varint(2+j))
            else:
                out.extend(varint(0))
        elif single_cut:
            out.extend(self.seed)
        pool=compact.Pool([route(name) for name in names],payloads,extra or {})
        out.extend(_rows(pool,replace(m,rows=m.rows[n-length:]),self.i,positions or {},set(required)))
        return bytes(out)


def verify(source, views, i, evidence, public_names, payloads, *, extra=None, ordered_scope=None):
    r=Reader(evidence)
    tag=r.take(8)
    require(tag in (b"SWtail01",b"SWtail02"),"wrong source suffix format")
    if tag==b"SWtail01":
        old,new=_bounds(source,views,i)
        base,first_event=old.size,old.events
    else:
        base,first_event,new=cut_bounds(source,views,i,r)
    length=compact.natural(r)
    n=new.events-first_event
    require(0<length<=n,"invalid certified suffix extent")
    names=tuple(public_names)
    first=None
    if length==n:
        value=r.take(32) if tag==b"SWtail02" else frame_seed(source[0].scope,i,old,new)
    else:
        value=r.take(32)
        which=compact.natural(r)
        if which:
            # This out-of-band profile approves a source that sorts original
            # key byte strings before hashing routes, even for a stateful mapper.
            require(ordered_scope==source[0].scope, "no pinned original name-order semantics")
            if which==1:
                size=compact.natural(r)
                require(1<=size<=1024,"invalid lexical guard length")
                first=r.take(size)
            else:
                require(which-2<len(names),"unknown lexical guard reference")
                first=names[which-2]
            require(key_bytes(first),"invalid original group name")
    pool=compact.Pool([route(name) for name in names],payloads,extra or {})
    rows,expanded=_read_rows(pool,base,new.size-base,length,i,r)
    r.done()
    require(len({k for k,_ in rows})==length and finish(_advance(value,rows))==new.tape,
            "different original grouped suffix")
    require(first is None or route(first)==rows[0][0],"lexical guard does not open the first disclosed group")
    return Suffix(Opened(i,base,new.size,rows,expanded),length==n,first)
