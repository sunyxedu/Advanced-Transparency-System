"""Stream true mapper emissions into unchanged historical BI and BG2 root calculations."""

from bisect import bisect_left, bisect_right
from hashlib import sha256
from itertools import accumulate, groupby, islice
from pathlib import Path
from tempfile import TemporaryDirectory

import age_hash_forest as forest
from birth_registry import head as birth_head
from check_ct_certified_service import policy as run_mapper
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
from interleaved_replay import Relay, build
from interleaved_replay_plan import choose,peak,two_lanes
import nested_postings as hist
from packed_digit_runs import require
from registered_rows import Entry,combined
from remote_native_residual import named,parts,key_route,key_name,row_bytes,row_value
from shared_window_genesis import public_request
import shared_window_genesis_head as signed
from single_posting_merkle import leaf
from temporal_native_fold import collect,PatriciaHistory,Row,distinct_runs
from temporal_peak_schedule import ScheduledRows
from temporal_replay_reader import Raw,Queries
from temporal_replay_tape import inflated,Tape


def posting_groups(rows, calendar):
    def coordinates(v):
        name,p,h=parts(v)
        require(len(h)==32 and calendar and p<calendar[-1],'wrong native occurrence')
        return name,bisect_right(calendar,p)+1
    for (name,e),items in groupby(rows,key=coordinates):
        peaks=[];count=0
        for v in items:
            _,p,h=parts(v)
            hist.carry(count,peaks,hist.atom(p,h),hist.join);count+=1
        yield name,e,hist.fold(peaks,hist.join)


def secondary_key(v):
    require(type(v) is bytes and v[:1] in (b'B',b'R'),'invalid native target')
    if v[0]==ord('R'):return row_value(v[1:]).ordinal
    require(len(v)==69,'invalid native birth event')
    return int.from_bytes(v[1:33],'big')


def registered_events(groups,epochs,counts,policy,*,reverse=False):
    used=[0]*len(counts);starts=list(accumulate(counts,initial=0))
    for name,entries in groupby(groups,key=lambda x:x[0]):
        key=route(name);previous=None;rank=0
        for _,e,ref in entries:
            require(1<=e<len(counts) and used[e]<counts[e],'unavailable original group ordinal')
            index_in_frame=counts[e]-1-used[e] if reverse else used[e]
            idx=starts[e]+index_in_frame;used[e]+=1
            slot=bisect_left(epochs,e)
            require(slot<len(epochs),'group beyond selected original checkpoint')
            if previous is None:
                h=leaf(key,birth_head(policy.scope,key,ref.first)).digest
                yield b'B'+key.to_bytes(32,'big')+slot.to_bytes(4,'big')+h
                chain=policy.start(key)
            else:
                old,at,entry=previous
                dead=Entry(key,entry.rank,entry.pos,entry.leaf,entry.prior,idx+1)
                yield b'R'+row_bytes(Row(old,at,entry.tag(policy) if at!=slot else None,slot,dead.tag(policy)))
                chain=entry.chain(policy)
            rank+=1
            previous=idx,slot,Entry(key,rank,ref.first,TreeHash.leaf(ref.encode()),chain)
        idx,slot,entry=previous
        yield b'R'+row_bytes(Row(idx,slot,entry.tag(policy),None,None))
    require(used==counts,'different original per-epoch group counts')


def registered_roots(events,epochs,counts,policy):
    prefix=list(accumulate(counts))
    extents=[prefix[e] for e in epochs]
    rows=ScheduledRows(forest.Suite(policy.scope),extents)
    births=PatriciaHistory()
    for v in events:
        key=secondary_key(v)
        if v[:1]==b'B':
            slot=int.from_bytes(v[33:37],'big')
            require(slot<len(epochs),'wrong original birth slot')
            births.add(key,[(slot,v[37:])])
        else:rows.add(row_value(v[1:]))
    return distinct_runs(zip(rows.finish(),births.finish(len(epochs)),strict=True),lambda r,b:combined(policy,r,b))


class Descending:
    __slots__=('value',)
    def __init__(self,value):self.value=value
    def __lt__(self,other):return self.value>other.value
    def __eq__(self,other):return self.value==other.value


def ordering(grouped,reverse):
    if not reverse:return key_name if grouped else key_route
    def key(v):
        name,p,_=parts(v)
        return (Descending(name),p) if grouped else (-route(name),name,p)
    return key


def secondary_tape(rows,order,calendar,epochs,policy,capacity,method,reverse):
    groups=list(posting_groups((rows[i] for i in order),calendar))
    counts=[0]*(epochs[-1]+1)
    for _,e,_ in groups:counts[e]+=1
    other=list(registered_events(groups,epochs,counts,policy,reverse=reverse))
    orders=[sorted((i for i,v in enumerate(other) if v[:1]==k),key=lambda i:secondary_key(other[i]))
            for k in (b'B',b'R')]
    if method=='literal':
        seq=orders[0]+orders[1];keep=set()
    else:
        seq,keep=two_lanes(orders,capacity,[len(v) for v in other],exact_one=method=='exact')
    return build(other,seq,keep),counts


def prepare(rows, calendar, epochs, role, policy, capacity, *, method):
    grouped=role=='grouped';key=ordering(grouped,False)
    order=sorted(range(len(rows)),key=lambda i:key(rows[i]))
    def selection(values,seq,b):
        if method=='literal':return set()
        return choose(seq,b,[len(v) for v in values],exact_one=method=='exact')
    first=selection(rows,order,capacity)
    reverse=False;plan_info={}
    if method=='rectangle' and rows:
        from relay_rectangle_plan import chain
        ranks=[0]*len(rows)
        for j,i in enumerate(order):ranks[i]=j
        width=min(capacity+1,len(rows))
        flipped,picked,_,plan_info=chain(ranks,width,step=1)
        back=ordering(grouped,True)
        descending=sorted(range(len(rows)),key=lambda i:back(rows[i]))
        box_order=descending if flipped else order
        picked=set(picked)
        require(peak(box_order,picked)<=capacity,'infeasible lifted block chain')
        other=selection(rows,descending,capacity)
        reverse,order,first=max(((False,order,first),(True,descending,other),(flipped,box_order,picked)),
                                key=lambda z:(len(z[2]),sum(len(rows[i]) for i in z[2])))
        plan_info.update(box_rows=len(picked),box_reversed=flipped,selected_reversed=reverse)
    tapes=[build(rows,order,first)]
    counts=None
    if grouped:
        secondary,counts=secondary_tape(rows,order,calendar,epochs,policy,capacity,method,reverse)
        tapes.append(secondary)
    return tapes,counts,reverse,plan_info


def read(trust,role,calendar,requests,rawfile,reader,wasm,go,streams,counts,capacity,*,reverse=False,
         box_header=None,explicit_ids=False):
    require(role in ('ordinary','grouped'),'unknown native issuance')
    grouped=role=='grouped'
    pins,issued,n=public_request(calendar,requests)
    epochs=sorted(issued) or [0]
    require(len(streams)==1+grouped and (counts is None if not grouped else type(counts) is list and
            len(counts)==epochs[-1]+1 and counts[0]==0 and all(type(x) is int and 0<=x<1<<64 for x in counts)),
            'different historical scope or frame count')
    require(wasm is not None and sha256(Path(wasm).read_bytes()).digest()==trust.policy,'unapproved mapper')
    require(type(reverse) is bool,'invalid native key traversal')
    key=ordering(grouped,reverse)
    if box_header is None:
        main=Relay(streams[0],capacity,key,max_row=65535+42)
    else:
        from historical_relay_boxes import BoxRelay,IdRelay
        checker=IdRelay if explicit_ids else BoxRelay
        main=checker(box_header,streams[0],ordering(grouped,False),key,reverse,capacity)
    extra=Relay(streams[1],capacity,secondary_key,max_row=100,lane=lambda v:v[:1]) if grouped else None
    queries=Queries(requests)
    with TemporaryDirectory() as home, inflated(rawfile) as (layout,stream):
        tape=Tape(stream,layout,n,Path(home))
        public=signed.public_roots(trust.origin,tape.evidence[0],go)
        raw=Raw(n,pins,public[1]);records=iter(tape)
        with run_mapper(reader,wasm,trust.policy) as project:
            def chronological():
                pos=0
                for end in calendar[:epochs[-1]]:
                    while pos<end:
                        batch=list(islice(records,min(256,end-pos)))
                        require(batch,'missing original inputs')
                        names=project(batch);require(len(names)==len(batch),'incomplete approved output')
                        for value,keys in zip(batch,names,strict=True):
                            h=TreeHash.leaf(value);raw.add(h)
                            for k in sorted(set(keys)):
                                require(key_bytes(k),'invalid original emission')
                                queries.witness(k,pos,value)
                                yield named(k,pos)+h
                            pos+=1
                require(pos==n and next(records,None) is None,'wrong original sequence extent')
            groups=posting_groups(main.ordered(chronological()),calendar)
            if grouped:
                events=registered_events(groups,epochs,counts,trust.rules(),reverse=reverse)
                roots=registered_roots(extra.ordered(events),epochs,counts,trust.rules())
            else:
                roots,_,_=collect(((route(k),e,0,ref) for k,e,ref in groups),epochs,None,trust.rules(),None,
                                  ordinary=True,grouped=False,reverse=reverse)
        module=tape.finish()
        require(module is None or sha256(module).digest()==trust.policy,'wrong delivered mapper')
        high,_,_=signed.read_verified_prefix(raw,tape.evidence[1],public)
    require(all(roots[j]==issued[e] for j,e in enumerate(epochs) if e in issued),'different original auxiliary root')
    cost=dict(source=n,external_signed_size=high,held_aux_roots=len(issued),held_raw_roots=len(pins),first=main.stats())
    if grouped:cost['second']=extra.stats()
    return queries.finish(n),cost
