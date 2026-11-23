"""Share one original CARRY chain, ranked normalized gaps and fully disclosed replay runs."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from heapq import merge
from pathlib import Path

import checkpoint_manifest as manifest
from check_ct_certified_service import policy
from compact_manifest_projection import Pool,get_keys,natural,put_keys
from ct_balance_log import route
from ct_semantic_index import varint
import licensed_record_projection as lp
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as joint
import rank_inferred_batch as rank
from rank_source_windows import original_queries
from rfc_source_batch import aligned_widths
import shared_manifest_source as carry
import shared_window_genesis as genesis
from shared_window_inputs import known_nodes
from shared_window_service import checked_requests
from vindex_history import digest,uint


TAG=b'MRframe1'


def _runs(ends,chosen):
    start=None
    for i in range(len(ends)+1):
        if i in chosen:
            if start is None:
                start=i
        elif start is not None:
            yield start,i
            start=None


def _coordinates(ends,chosen):
    bounds=[0,*ends]
    return tuple(p for a,b in _runs(ends,chosen) for p in range(bounds[a],bounds[b]))


def _query_parts(qs,labels):
    seen=defaultdict(list)
    for p in sorted(labels):
        for name in labels[p]:
            seen[name].append(p)
    original=[]
    reduced=defaultdict(list)
    for _,size,_,name,lo,hi,latest,_ in qs:
        points=seen[name]
        a,b=bisect_left(points,lo),bisect_left(points,hi)
        local=points[max(a,b-1) if latest else a:b]
        req=(size,local[-1]+1 if latest and local else lo,hi,latest)
        key=route(name).to_bytes(32,'big')
        reduced[key].append(req)
        original.append((key,req,local))
    return original,reduced


def _pool(questions,local):
    known=[route(name) for name in sorted({q[3] for q in questions})]
    pool=Pool(known,{}, {})
    for k in sorted({k for m in local.values() for k,_ in m.rows}):
        if k not in pool.ids:
            pool.add(k)
    return pool


def _cells(ends):
    result=[]
    start=0
    for end in ends:
        cells=[]
        for w in aligned_widths(start,end):
            cells.append((start,w))
            start+=w
        result.append(cells)
    return result


def _replay(mapper,trust,rows):
    reader,wasm=mapper
    require(sha256(Path(wasm).read_bytes()).digest()==trust.policy,'unapproved original mapper')
    with policy(reader,wasm,trust.policy) as project:
        for a in range(0,len(rows),256):
            batch=rows[a:a+256]
            output=project(batch)
            require(len(output)==len(batch),'truncated original mapper result')
            yield from map(set,output)


class Publisher:
    def __init__(self,original,questions):
        self.s=original
        self.questions=questions
        self.views=original.views['ordinary']
        self.ends=[v.size for v in self.views[1:]]
        self.bounds=[0,*self.ends]
        self.cells=_cells(self.ends)
        self.handles=[]
        self.manifests=[]
        for i,(a,b) in enumerate(zip(self.bounds,self.ends)):
            frame,groups=carry.stored_frame(original,i,a,b,rows=True)
            self.handles.append(groups)
            self.manifests.append(manifest.Manifest(original.trust.policy,a,b-a,frame.tiles,
                                                    tuple((k,node.ref) for k,node in groups)))
        self.cache={}

    def feedback(self,chosen,labels):
        """At most one prefix-causal predictor pass per reset date across all masks."""
        predicted=labels.copy()
        for a,b in _runs(self.ends,chosen):
            if a not in self.cache:
                start=self.bounds[a]
                mismatches={}
                last=start
                try:
                    for p,names in enumerate(_replay((self.s.reader,self.s.wasm),self.s.trust,self.s.raw[start:self.ends[-1]]),start):
                        last=p+1
                        if names!=set(self.s.labels[p]):
                            mismatches[p]=names
                except (RuntimeError,ValueError,BrokenPipeError,AssertionError):
                    pass
                self.cache[a]=last,mismatches
            last,overrides=self.cache[a]
            if last<self.bounds[b]:
                return [False,lp.patch_labels(self.questions,self.ends[-1],labels,{},truth=self.s.labels)]
            predicted.update((p,names) for p,names in overrides.items() if p<self.bounds[b])
        if predicted==labels:
            return None
        return [True,lp.patch_labels(self.questions,self.ends[-1],labels,predicted,truth=self.s.labels)]

    def plan_predictor(self,chosen,**prices):
        from mixed_predictor_runs import make
        ids=_coordinates(self.ends,chosen)
        return make(self.ends,chosen,{p:self.s.raw[p] for p in ids},self.s.labels,self.questions,
                    (self.s.reader,self.s.wasm),self.s.trust.policy,**prices)

    def body(self,chosen,*,layout=2,state_program=None):
        chosen=set(chosen)
        require(all(type(i) is int and 0<=i<len(self.ends) for i in chosen),'invalid original replay set')
        ids=_coordinates(self.ends,chosen)
        records={p:self.s.raw[p] for p in ids}
        labels={p:set(self.s.labels[p]) for p in ids}
        local={i:self.manifests[i] for i in chosen}
        pool=_pool(self.questions,local)
        _,requests=_query_parts(self.questions,labels)
        forest=defaultdict(list)
        header=bytearray()
        for i,groups in enumerate(self.handles):
            if i in chosen:
                continue
            keys=[k for k,_ in groups]
            header.extend(varint(len(keys))+put_keys(pool,keys))
            for k,node in groups:
                key=k.to_bytes(32,'big')
                forest[key].append(node)
                requests.setdefault(key,[])
        forest={k:forest[k] for k in requests}
        n=self.ends[-1]
        cover=self.views[-1].raw
        _,pins=original_queries(self.questions,n,cover)
        claimed={k:joint.batch_positions(forest[k],v) for k,v in requests.items()}
        cuts=tuple(a+w for cells in self.cells for a,w in cells)
        proof,stats=rank.encode(self.s.tree.at(n),forest,requests,claimed,pins,self.s.raw,derive_roots=True,bulk=True,
                                extra_cuts=cuts,known_raw=known_nodes(records))
        advice=state_program if state_program is not None else self.feedback(chosen,labels)
        return [TAG,self.ends,lp.encode_positions(len(self.ends),chosen),layout,genesis.record_tape(list(records.values()),layout),
                advice,bytes(header),None if any(q[1]==n for q in self.questions) else cover,proof],stats


def read_projection(original,signed,note,questions,body,mapper,*,kind='ordinary',held=()):
    require(kind in ('ordinary','grouped') and type(body) is list and len(body)==9 and body[0]==TAG,'wrong original mixed source')
    _,ends,mask,layout,tape,feedback,header,cover,proof=body
    n=original.size
    require(type(ends) is list and len(ends)==original.epochs and ends[-1]==n
            and all(uint(b) and 0<b-a<=1<<20 for a,b in zip([0,*ends],ends)),'wrong old application cuts')
    require(type(layout) is int and layout in range(3),'unknown original record tape')
    chosen=lp.read_positions(len(ends),mask)
    ids=_coordinates(ends,chosen)
    rows=genesis.records(tape,layout,len(ids))
    records=dict(zip(ids,rows,strict=True))
    boundary_program=type(feedback) is bytes
    predict=not boundary_program
    if boundary_program:
        from mixed_predictor_runs import read
        labels=read(ends,chosen,records,questions,mapper,original.trust.policy,feedback)
    elif feedback is not None:
        require(type(feedback) is list and len(feedback)==2 and type(feedback[0]) is bool,'wrong state correction')
        predict=feedback[0]
    bounds=[0,*ends]
    if not boundary_program:
        labels={}
    if predict and ids:
        require(mapper is not None,'missing enrolled mapper for original replay')
        for a,b in _runs(ends,chosen):
            lo,hi=bounds[a],bounds[b]
            labels.update(zip(range(lo,hi),_replay(mapper,original.trust,[records[p] for p in range(lo,hi)]),strict=True))
    if feedback is not None and not boundary_program:
        labels=lp.patch_labels(questions,n,set(ids),labels,wire=feedback[1])
    local={}
    for i in sorted(chosen):
        part=range(bounds[i],ends[i])
        local[i],_=manifest.make(original.trust.policy,bounds[i],[records[p] for p in part],[labels[p] for p in part])
    physical=known_nodes(records)
    original_queries_list,requests=_query_parts(questions,labels)
    if any(q[1]==n for q in questions):
        require(cover is None,'duplicated terminal pin')
        cover=next(q[2] for q in questions if q[1]==n)
    _,pins=original_queries(questions,n,cover)
    pool=_pool(questions,local)
    rdr=Reader(header)
    outside={}
    counts=defaultdict(int)
    for i in range(len(ends)):
        if i in chosen:
            continue
        k=natural(rdr)
        require(k<=len(proof),'oversized normalized frame')
        outside[i]=get_keys(pool,k,rdr)
        for route_id in outside[i]:
            key=route_id.to_bytes(32,'big')
            counts[key]+=1
            requests.setdefault(key,[])
    rdr.done()
    cells=_cells(ends)
    need={c for span in cells for c in span}
    actual={}
    def observe(a,w,value):
        if (a,w) in need:
            actual[a,w]=value
    saved=[]
    def bind(derived):
        require(actual.keys()==need,'missing original application RFC tile')
        frames=[]
        index=defaultdict(int)
        for i,stop in enumerate(ends):
            tiles=tuple(actual[c] for c in cells[i])
            if i in local:
                m=local[i]
                require(tiles==m.roots,'replayed bodies contradict the original RFC tiles')
            else:
                items=[]
                for k in outside[i]:
                    key=k.to_bytes(32,'big')
                    ref=derived[key][index[key]]
                    require(bounds[i]<=ref.first<=ref.last<stop,'occurrence crosses its old application frame')
                    items.append((k,ref))
                    index[key]+=1
                m=manifest.Manifest(original.trust.policy,bounds[i],stop-bounds[i],tiles,tuple(items))
            frames.append(m)
        p=carry.open_frames(original,tuple(frames),signed,note)
        context,views=(p.binary,p.binary_views) if kind=='ordinary' else (p.grouped,p.grouped_views)
        checked_requests(kind,questions,context,dict(enumerate(views)))
        for role,i,h in held:
            require(role in ('ordinary','grouped') and uint(i) and i<len(views) and digest(h),'invalid extra old native pin')
            value=p.binary_views[i].mapping if role=='ordinary' else p.grouped_views[i].root
            require(h==value,'different additional native issuance')
        saved.append(p)
    cuts=tuple(a+w for span in cells for a,w in span)
    hits,_=rank.read(n,{k:[None]*counts[k] for k in requests},requests,pins,proof,bind_roots=bind,
                     extra_cuts=cuts,observe_raw=observe,known_raw=physical)
    answers=[]
    for key,req,touched in original_queries_list:
        other=hits[(key,*req)]
        if req[-1]:
            answers.append(other or tuple((p,records[p]) for p in touched))
        else:
            # Rows from different original frames cannot own the same position.
            answers.append(tuple(merge(other,((p,records[p]) for p in touched))))
    return tuple(answers),saved[0]
