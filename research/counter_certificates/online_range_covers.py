"""Immediate immutable-source window answers with one active chunk root and exact completed range bands."""

from bisect import bisect_left
from dataclasses import dataclass
from itertools import groupby

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from pascal_chunk_archive import ChunkArchive,ChunkView
from pascal_packed_archive import Native,PackedView
from pascal_range_index import capacity,exact_height,optimal_split
from snapshot_hash_archive import Head,validate
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@dataclass(frozen=True,slots=True)
class Cover:
    band:int
    head:Head
    view:object
    exact:bool


@dataclass(frozen=True,slots=True)
class Step:
    kind:str
    before:object
    after:object
    rows:tuple
    band:int
    issuer_end:int


@dataclass(frozen=True,slots=True)
class Issuance:
    size:int
    count:int
    pin:object


def _freeze(live):
    """The exact static minimizer uses the live chunk leaves' already bound native hashes."""
    cells=[v for chunk in live.archive.outer.cells if chunk is not None for v in chunk.storage.cells if v]
    require(len(cells)==live.head.count and all(a.first<b.first for a,b in zip(cells,cells[1:])),
            'incorrect chronological source endpoint for closed cover')
    band=exact_height(len(cells))
    def visit(at,n,limits):
        if n==1:
            return cells[at]
        m,l,r=optimal_split(*limits,n)
        x,y=visit(at,m,l),visit(at+m,n-m,r)
        return Native(n,branch(x.count,x.digest,y.count,y.digest),x.first,y.last,x,y)
    root=visit(0,len(cells),(band,band,band)) if cells else None
    head=Head(live.head.size,len(cells),root.digest if root else TreeHash.empty,root)
    # The source's immutable raw hashes are shared with every closed tuple. No live chunk root is retained here.
    source=RawHashes(live.archive.raw_hashes)
    return Cover(band,head,PackedView(source,head),True)


@dataclass(frozen=True,slots=True)
class RawHashes:
    raw_hashes:dict


class OnlineRangeCovers:
    def __init__(self,*,on_step=None):
        self.on_step=on_step
        self.chunk=ChunkArchive()
        self.closed=[]
        self._ends=[]
        self.ledger=[Issuance(0,0,None)]
        self.work=[]
        self.sealed=False

    @property
    def current(self):
        if self.sealed:
            return self.closed[-1].view
        return ChunkView(self.chunk,self.chunk.heads[-1])

    def _record(self,events,kind,before,after,rows,band,issuer_end):
        if self.on_step is not None:
            events.append(Step(kind,before,after,tuple(rows),band,issuer_end))

    def _advance(self,end,rows,issuer_end,stat,events):
        old=self.current
        if end==old.head.size:
            require(not rows,'nonempty rows in zero-width original interval')
            return
        new=self.chunk.publish(end,rows)
        work=self.chunk.work.pop()
        self.chunk.heads[:]=[new]
        stat['active_joins']+=work['internal_hashes']
        stat['fresh_leaf_hashes']+=work['raw_leaf_hashes']
        stat['live_steps']+=1
        stat['local_slots_scanned']+=work['scanned_slots']
        stat['outer_slots_scanned']+=work['outer_scanned_slots']
        self._record(events,'advance',old,self.current,rows,exact_height(new.count),issuer_end)

    def _close(self,issuer_end,stat,events):
        current=self.current
        cover=_freeze(current)
        require(not self.closed or (self.closed[-1].head.size<cover.head.size and self.closed[-1].band<cover.band),
                'overlapping closed original capacity bands')
        self.closed.append(cover)
        self._ends.append(cover.head.size)
        stat['freezes']+=1
        stat['freeze_rows']+=cover.head.count
        stat['freeze_joins']+=max(0,cover.head.count-1)
        self._record(events,'freeze',current,cover.view,(),cover.band,issuer_end)

    def publish(self,end,records,*,pin=None):
        require(not self.sealed,'sealed online range catalogue')
        before=self.chunk.heads[-1]
        require(uint(end) and before.size<end,'invalid original cutoff')
        data=[]
        values={}
        for k,p,h in records:
            require(type(k) is int and 0<=k<1<<256 and uint(p) and before.size<=p<end and digest(h)
                    and values.setdefault(p,h)==h,'invalid original tuple in online range cover')
            data.append((k,p,h))
        data.sort(key=lambda row:(row[1],row[0]))
        require(uint(before.count+len(data)) and all(a[:2]!=b[:2] for a,b in zip(data,data[1:])),
                'duplicate or overflowing original range occurrence')
        stat=dict(live_steps=0,active_joins=0,fresh_leaf_hashes=0,freezes=0,freeze_rows=0,freeze_joins=0,
                  local_slots_scanned=0,outer_slots_scanned=0)
        pending=[]
        events=[]
        n=before.count
        h=exact_height(n)
        limit=capacity(h,h,h)
        for p,group in groupby(data,key=lambda row:row[1]):
            incoming=list(group)
            if n+len(incoming)>limit:
                self._advance(p,pending,end,stat,events)
                self._close(end,stat,events)
                pending=[]
                h=exact_height(n+len(incoming))
                limit=capacity(h,h,h)
            pending.extend(incoming)
            n+=len(incoming)
        self._advance(end,pending,end,stat,events)
        head=self.chunk.heads[-1]
        self.ledger.append(Issuance(end,head.count,pin))
        self.work.append(stat)
        for event in events:
            self.on_step(event)
        return self.cover_for(end)

    def cover_for(self,size):
        latest=self.chunk.heads[-1] if self.chunk is not None else self.closed[-1].head
        require(uint(size) and size<=latest.size,'unknown future original cutoff')
        i=bisect_left(self._ends,size)
        if i<len(self.closed):
            return self.closed[i]
        v=self.current
        return Cover(exact_height(v.head.count),v.head,v,False)

    def prove(self,size,requests,raw,*,positive_only=False):
        requests=tuple(requests)
        for q in requests:
            validate(*q,size)
        cover=self.cover_for(size)
        return cover,cover.view.prove(requests,raw,positive_only=positive_only)

    def seal(self):
        """Close a terminal corpus; future issuer records then require a separate writer."""
        require(not self.sealed,'range catalogue is already closed')
        end=self.chunk.heads[-1].size
        stat=dict(freezes=0,freeze_rows=0,freeze_joins=0)
        events=[]
        self._close(end,stat,events)
        self.sealed=True
        self.chunk=None
        for event in events:
            self.on_step(event)
        return self.closed[-1],stat
