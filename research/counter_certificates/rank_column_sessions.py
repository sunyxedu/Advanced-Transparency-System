"""Verify only the original publication columns needed by full, latest or empty historical queries."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import checkpoint_manifest as manifest
from compact_manifest_projection import Pool,get_keys,natural,put_keys
from ct_balance_log import route
from ct_semantic_index import varint
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
from rank_source_windows import original_queries,tiles
from rfc_source_batch import aligned_widths
import shared_issuance_cover as issued
from shared_manifest_source import stored_frame
from shared_window_service import release,original_source
import source_head_capsule as capsule
import source_stack_capsule as stacks
from vindex_history import uint


def _public(q):
    return [route(k) for k in sorted({r[3] for r in q})]


def _boundaries(tiles_):
    return tuple(sorted({x for a,w in tiles_ for x in (a,a+w) if x}))


def prepare(s,author,requests,kind,tariff=joint.Tariff()):
    states=s.views["ordinary"]
    n,root=states[-1].size,states[-1].raw
    req,pins=original_queries(requests,n,root)
    spans,claimed=[],{}
    source_rows=defaultdict(list)
    if not hasattr(s,"postings"):
        for i,(a,b) in enumerate(zip(states,states[1:])):
            _,handles=stored_frame(s,i,a.size,b.size,rows=True)
            for key,node in handles:
                source_rows[key].append(node)
    for name in sorted({r[3] for r in requests}):
        key=route(name).to_bytes(32,"big")
        roots=s.postings(name)[1] if hasattr(s,"postings") else source_rows[route(name)]
        positions=joint.batch_positions(roots,req[key])
        claimed[key]=positions
        windows=joint.Demand(req[key],positions,pins).windows
        spans.extend(zip(windows.starts,windows.ends))
    demand=joint.Windows(spans)
    selected=[i for i in range(1,len(states)) if demand.count(states[i-1].size,states[i].size)]
    cuts=sorted({q[0] for q in requests}|set(selected)|{i-1 for i in selected})
    cert=author.many(cuts) if kind in ("source","stack") else s.catalogues[kind].prove(cuts)
    forests=defaultdict(list)
    body=bytearray()
    pool=Pool(_public(requests),{}, {})
    frames=[]
    for i in selected:
        a,b=states[i-1].size,states[i].size
        _,handles=stored_frame(s,i-1,a,b,rows=True)
        keys=[k for k,_ in handles]
        frames.append((a,b,keys))
        body.extend(varint(len(keys))+put_keys(pool,keys))
        for k,node in handles:
            tag=k.to_bytes(32,"big")
            forests[tag].append(node)
            req.setdefault(tag,[])
            claimed.setdefault(tag,())
    for k in req:
        forests.setdefault(k,[])
    proof,stats=inferred.encode(s.tree.at(n),forests,req,claimed,pins,s.raw,tariff,derive_roots=True,bulk=True,
                                 extra_cuts=_boundaries(tiles(frames)))
    return [b"RCcols01",selected,cert,bytes(body),proof],dict(stats,frames=len(selected),catalogue=len(cert),layout=len(body))


def read(kind,source,requests,packet):
    require(kind in ("ordinary","grouped","source","stack") and type(packet) is list and len(packet)==5
            and packet[0]==b"RCcols01","invalid original column session")
    _,ids,edge,layout,body=packet
    cap=kind in ("source","stack")
    stop=source.state.epoch if cap else source[1].index
    require(type(ids) is list and all(uint(i) and 1<=i<=stop for i in ids) and ids==sorted(set(ids)),
            "invalid selected source frames")
    qids={r[0] for r in requests}
    all_ids=sorted(qids|set(ids)|{i-1 for i in ids})
    if cap:
        scheme=stacks if kind=="stack" else capsule
        require(type(source) is scheme.Verified,"different source catalogue domain")
        native=scheme.many(source,all_ids,edge)
        cuts={i:(n,h,c,scheme.record(i,n,h,c)) for i,(n,h,c) in native.items()}
        size,raw,policy=source.state.size,source.raw if kind=="stack" else source.state.raw,source.trust.policy
    else:
        views,clocks=issued.verify_with_clocks(source,all_ids,edge)
        cuts={}
        for i,v in views.items():
            n,h,aux=release(kind,v)
            cuts[i]=n,h,clocks[i],aux
        end=source[1].state if kind=="ordinary" else source[1].cut
        size,raw,policy=end.size,end.raw,source[0].policy
    req,pins=original_queries(requests,size,raw)
    for i,n,_,_,_,_,_,aux in requests:
        require(uint(i) and i in cuts and n<=cuts[i][0] and aux==cuts[i][3],"different original application view")
    pool=Pool(_public(requests),{}, {})
    r=Reader(layout)
    counts=defaultdict(int)
    frames=[]
    total=0
    for i in ids:
        a,b=cuts[i-1][0],cuts[i][0]
        terms=natural(r)
        total+=terms
        require(0<b-a<=1<<20 and terms<1<<32 and total<=len(body),"wrong original grouping extent")
        labels=get_keys(pool,terms,r)
        frames.append((a,b,labels))
        for k in labels:
            tag=k.to_bytes(32,"big")
            counts[tag]+=1
            req.setdefault(tag,[])
    r.done()
    desired=tiles(frames)
    needed=set(desired)
    values={}
    def observe(a,w,h):
        if (a,w) in needed:
            values[a,w]=h
    def bind(roots):
        require(values.keys()==needed,"missing original fenced raw subtrees")
        cursor=defaultdict(int)
        for i,(a,b,labels) in zip(ids,frames,strict=True):
            forest=[]
            offset=a
            for w in aligned_widths(a,b):
                forest.append(values[offset,w])
                offset+=w
            rows=[]
            for k in labels:
                tag=k.to_bytes(32,"big")
                ref=roots[tag][cursor[tag]]
                cursor[tag]+=1
                require(a<=ref.first<=ref.last<b,"source group outside original publication")
                rows.append((k,ref))
            m=manifest.Manifest(policy,a,b-a,tuple(forest),tuple(rows))
            require(sha256(b"CPCHAIN1"+cuts[i-1][2]+m.statement()).digest()==cuts[i][2],
                    "different original source column")
    answers,stats=inferred.read(size,{k:[None]*counts[k] for k in req},req,pins,body,bind_roots=bind,
                                extra_cuts=_boundaries(desired),observe_raw=observe)
    covered=joint.Windows([(a,b) for a,b,_ in frames])
    result=[]
    for _,n,_,k,lo,hi,last,_ in requests:
        answer=answers[route(k).to_bytes(32,"big"),n,lo,hi,last]
        start=answer[-1][0] if last and answer else lo
        require(covered.count(start,hi)==hi-start,"unopened original frame could contain a later or missing record")
        result.append(answer)
    return tuple(result),stats


def cold(kind,trust,image,host,notes,requests,context,packet):
    if kind in ("source","stack"):
        pair=caps.decode(context)
        require(type(pair) is list and len(pair)==(3 if kind=="stack" else 2) and type(pair[0]) is bytes,
                "invalid source capsule context")
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"source.receipt"
            path.write_bytes(pair[0])
            verified=(stacks.verify(trust,image,[path],host,pair[2],pair[1],notes) if kind=="stack"
                      else capsule.verify(trust,image,[path],host,pair[1],notes))
    else:
        verified=original_source(kind,trust,image,host,notes,context)
    return read(kind,verified,requests,packet)
