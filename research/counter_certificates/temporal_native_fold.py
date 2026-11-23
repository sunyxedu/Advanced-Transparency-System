"""Fold the original Patricia and bijective-forest digests at several selected publications."""

from bisect import bisect_left
from dataclasses import dataclass
from itertools import groupby

from birth_registry import head as birth_head
from nested_binary_control import head as posting_head
from nested_terminal import Frontier
from packed_digit_runs import require
from registered_rows import Entry,combined
import age_hash_forest as forest
import single_posting_merkle as patricia
from ct_cold_disclosure import TreeHash


def changes(left,right,at,merge):
    """Each side is a run list (first requested slot, value); None means not born yet."""
    i=j=0
    a=b=None
    while i<len(left) and left[i][0]<=at:a=left[i][1];i+=1
    while j<len(right) and right[j][0]<=at:b=right[j][1];j+=1
    out=[]
    while True:
        value=merge(a,b)
        if value is not None and (not out or out[-1][1]!=value):out.append((at,value))
        if i==len(left) and j==len(right):return out
        at=min(left[i][0] if i<len(left) else right[j][0],right[j][0] if j<len(right) else left[i][0])
        if i<len(left) and left[i][0]==at:a=left[i][1];i+=1
        if j<len(right) and right[j][0]==at:b=right[j][1];j+=1


class PatriciaHistory:
    def __init__(self,*,reverse=False):
        self.pending=[];self.last=None;self.series=[]
        self.reverse=reverse
        self.forks=0;self.visits=0;self.leaves=0;self.pending_runs=0;self.peak_runs=0

    def _close(self):
        bit,left=self.pending.pop()
        self.pending_runs-=len(left)
        right=self.series
        early,late=(left,right) if left[0][0]<=right[0][0] else (right,left)
        when=late[0][0]
        cut=len(early)
        while cut and early[cut-1][0]>=when:cut-=1
        # The older, still-unary prefix remains in its original array. Only the forked suffix moves.
        suffix=early[cut:];del early[cut:]
        old=early[-1][1] if early else None
        i=j=0;other=None
        while i<len(suffix) or j<len(late):
            t=min(suffix[i][0] if i<len(suffix) else late[j][0],late[j][0] if j<len(late) else suffix[i][0])
            if i<len(suffix) and suffix[i][0]==t:old=suffix[i][1];i+=1
            if j<len(late) and late[j][0]==t:other=late[j][1];j+=1
            a,b=(old,other) if early is left else (other,old)
            if self.reverse:a,b=b,a
            self.visits+=1;self.forks+=1
            early.append((t,patricia.fork_hash(bit,a,b)))
        self.series=early
        self.peak_runs=max(self.peak_runs,self.pending_runs+len(self.series))

    def add(self,key,series):
        if self.reverse:key=((1<<256)-1)^key
        require(series and (self.last is None or self.last<key),'unordered native key histories')
        if self.last is not None:
            bit=256-(self.last^key).bit_length()
            while self.pending and self.pending[-1][0]>bit:self._close()
            require(not self.pending or self.pending[-1][0]<bit,'invalid Patricia divergence')
            self.pending.append((bit,self.series))
            self.pending_runs+=len(self.series)
        self.last=key;self.series=series;self.leaves+=len(series)
        self.peak_runs=max(self.peak_runs,self.pending_runs+len(series))

    def finish(self,slots):
        while self.pending:self._close()
        j=0;cur=patricia.EMPTY;roots=[]
        for t in range(slots):
            if j<len(self.series) and self.series[j][0]==t:cur=self.series[j][1];j+=1
            roots.append(cur)
        require(j==len(self.series),'unconsumed key events')
        return roots


@dataclass(frozen=True,slots=True)
class Row:
    ordinal:int
    born:int
    live:bytes|None
    retired:int|None
    dead:bytes|None


class RowHistory:
    def __init__(self,suite,counts):
        self.suite=suite;self.counts=counts
        self.headers=[suite.empty]*len(counts)
        self.forks=self.header_count=self.peak_runs=self.pending_runs=0
        self.stack=[];self.n=0

    def _capture(self,start,h,series):
        width=1<<h
        enter=bisect_left(self.counts,start+2*width-1)
        parent=start-start%(2*width)
        leave=bisect_left(self.counts,parent+4*width-1)
        j=0;previous=None;cached=None
        for t in range(enter,leave):
            while j+1<len(series) and series[j+1][0]<=t:j+=1
            require(series and series[j][0]<=t,'missing original peak value')
            inputs=series[j][1],self.headers[t]
            if inputs!=previous:
                cached=self.suite.header(h,*inputs);previous=inputs;self.header_count+=1
            self.headers[t]=cached

    def add(self,entry):
        require(entry.ordinal==self.n and 0<=entry.born<len(self.counts),'invalid chronological forest row')
        series=[]
        if entry.retired!=entry.born:series.append((entry.born,entry.live))
        if entry.retired is not None:
            require(entry.born<=entry.retired<len(self.counts) and entry.dead is not None,'invalid retirement')
            series.append((entry.retired,entry.dead))
        start=self.n;h=0;self.n+=1
        self._capture(start,h,series)
        while self.stack and self.stack[-1][1]==h:
            a,_,left=self.stack.pop();self.pending_runs-=len(left)
            h+=1;start=a
            enter=bisect_left(self.counts,a+(2<<h)-1)
            if enter<len(self.counts):
                def join(x,y):
                    require(x is not None and y is not None,'missing child at native merge')
                    self.forks+=1
                    return self.suite.join(h,x,y)
                series=changes(left,series,enter,join)
                self._capture(start,h,series)
            else:series=[]
        self.stack.append((start,h,series));self.pending_runs+=len(series)
        self.peak_runs=max(self.peak_runs,self.pending_runs)

    def finish(self):
        require(not self.counts or self.n==self.counts[-1],'wrong original forest extent')
        return distinct_runs(zip(self.counts,self.headers,strict=True),self.suite.root)


def collect(groups,epochs,counts,policy,keep_row,*,ordinary=True,grouped=True,reverse=False):
    """groups is ordered by (route, epoch); epoch and absolute row ID refer to the original frame order."""
    bi=PatriciaHistory(reverse=reverse);birth=PatriciaHistory(reverse=reverse);total_groups=0
    require(counts is not None or not grouped,'chronological row counts required for BG2')
    limit=epochs[-1]
    for key,records in groupby(groups,key=lambda v:v[0]):
        end=Frontier() if ordinary else None
        heads=[];previous=None;last_epoch=0;rank=0
        for _,epoch,ordinal,ref in records:
            require(last_epoch<epoch<=limit and (counts is None or 0<=ordinal<counts[-1]),'invalid ordered original group')
            last_epoch=epoch;at=bisect_left(epochs,epoch);total_groups+=1;rank+=1
            if ordinary:
                item=end.append_leaf(ref)
                if previous is not None and previous[0]!=at:
                    t,prior_item=previous
                    heads.append((t,patricia.leaf(key,posting_head(prior_item)).digest))
                previous=(at,item)
            if grouped:
                if rank==1:
                    birth.add(key,[(at,patricia.leaf(key,birth_head(policy.scope,key,ref.first)).digest)])
                    chain=policy.start(key)
                else:
                    dead=Entry(key,rank-1,body.pos,body.leaf,body.prior,ordinal+1)
                    keep_row(Row(old_ord,old_at,body.tag(policy) if old_at!=at else None,at,dead.tag(policy)))
                    chain=body.chain(policy)
                body=Entry(key,rank,ref.first,TreeHash.leaf(ref.encode()),chain)
                old_ord,old_at=ordinal,at
        if ordinary:
            t,item=previous;heads.append((t,patricia.leaf(key,posting_head(item)).digest))
            bi.add(key,heads)
        if grouped:keep_row(Row(old_ord,old_at,body.tag(policy),None,None))
    require(counts is None or total_groups==counts[-1],'incomplete native group stream')
    roots=bi.finish(len(epochs)) if ordinary else []
    registry=birth.finish(len(epochs)) if grouped else []
    return roots,registry,dict(groups=total_groups,bi_forks=bi.forks,bi_leaf_versions=bi.leaves,
        bi_merge_steps=bi.visits,bi_frontier_runs=bi.peak_runs,birth_forks=birth.forks,birth_frontier_runs=birth.peak_runs)


def distinct_runs(arguments,compute):
    values=[];last=None;value=None
    for args in arguments:
        if args!=last:
            value=compute(*args);last=args
        values.append(value)
    return values


def finish_rows(rows,counts,policy,registry,*,scheduled=True):
    from temporal_peak_schedule import ScheduledRows
    history=(ScheduledRows if scheduled else RowHistory)(forest.Suite(policy.scope),counts)
    for row in rows:history.add(row)
    roots=distinct_runs(zip(history.finish(),registry,strict=True),lambda r,b:combined(policy,r,b))
    return roots,dict(row_forks=history.forks,row_headers=history.header_count,row_frontier_runs=history.peak_runs)
