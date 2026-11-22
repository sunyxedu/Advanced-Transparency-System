"""One name-ordered pass builds BG2 rows; only births need arbitrary route sorting."""

from bisect import bisect_left
from heapq import merge
from itertools import groupby

from birth_registry import head as birth_head
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from nested_postings import atom,carry,fold,join
from packed_digit_runs import require
from registered_rows import Entry
from single_posting_merkle import leaf
from temporal_native_fold import PatriciaHistory,Row,finish_rows


def evaluate(covered,epochs,policy):
    backend=covered.residual;last=epochs[-1]
    if getattr(backend,'counts_hint',None) is None:
        sizes=[0]*(last+1)
        for (_,_,e),group in covered.groups(False):sizes[e]+=1
        if hasattr(backend,'record_counts'):backend.record_counts(sizes)
    else:
        sizes=backend.counts_hint
        require(len(sizes)==last+1 and sizes[0]==0,'incorrect proposed original calendar')
    prefix=[0]
    for size in sizes[1:]:prefix.append(prefix[-1]+size)
    if hasattr(backend,'row_boundaries'):backend.row_boundaries(prefix,epochs,policy)
    slots=[0]*(last+1);j=0
    for e in range(last+1):
        while epochs[j]<e:j+=1
        slots[e]=j
    ranks=[0]*(last+1);births=[]
    def save(ordinal,start,entry,holder,stop,following):
        alive=None if start==stop else entry.tag(policy)
        dead=(Entry(entry.key,entry.rank,entry.pos,entry.leaf,entry.prior,following).tag(policy) if stop is not None else None)
        value=Row(ordinal,start,alive,stop,dead)
        if holder is None:backend.row(value)
        else:holder.row=value
    for name,parts in groupby(covered.groups(False),key=lambda v:v[0][1]):
        k=route(name);rank=0;previous=None
        for (_,_,e),events in parts:
            index=prefix[e-1]+ranks[e];ranks[e]+=1
            require(ranks[e]<=sizes[e],'incorrect proposed original group count')
            holder=None;peaks=[];count=0
            for _,_,_,p,h,hit in events:
                if hit is not None and holder is None:holder=hit
                carry(count,peaks,atom(p,h),join);count+=1
            ref=fold(peaks,join);at=slots[e]
            if previous is None:
                birth=(k,at,leaf(k,birth_head(policy.scope,k,ref.first)).digest)
                if name in covered.hits:births.append(birth)
                else:backend.birth(birth,name,ref.first)
                state=policy.start(k)
            else:
                save(*previous,at,index+1)
                state=previous[2].chain(policy)
            rank+=1
            entry=Entry(k,rank,ref.first,TreeHash.leaf(ref.encode()),state)
            previous=index,at,entry,holder
        save(*previous,None,0)
    require(ranks==sizes,'proposed group counts disagree with normalized input')
    registry=PatriciaHistory()
    for key,t,digest in merge(sorted(births),backend.by_birth()):
        registry.add(key,[(t,digest)])
    def local(hits):return (v.row for v in hits if v.row is not None)
    rows=merge(backend.by_row(),*(local(g) for g in covered.hits.values()),key=lambda v:v.ordinal)
    roots,cost=finish_rows(rows,[prefix[t] for t in epochs],policy,registry.finish(len(epochs)))
    return roots,dict(**cost,groups=prefix[-1],birth_forks=registry.forks,birth_frontier_runs=registry.peak_runs,
                      output_supported_births=len(births))
