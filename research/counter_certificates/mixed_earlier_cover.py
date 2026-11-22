"""Complete old-window answers from one proven earlier cover, signed raw tail and a checked insertion seam."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from struct import pack
from types import SimpleNamespace

import causal_cover_source as causal
from check_ct_certified_service import policy
import compact_snapshot_hash as compact
import covering_history as cv
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader
from original_extension_indexes import build_case
from packed_digit_runs import require
from pascal_packed_archive import Native,PackedView
import pascal_packed_archive_link as rebracket
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
import snapshot_hash_archive as index
import snapshot_window_service as windows
import sorted_batch_edit as edits
from vindex_history import uint


@dataclass
class Material:
    s:object
    frames:object
    archive:object
    covers:object
    model:str
    receipt:Path
    image:bytes
    base_image:bytes


def setup(case,end,root,history):
    s=build_case(case,end,root=root);archive=index.Archive();frames=flat.Material(s,archive)
    if case=='go':
        covers=causal.Stream(s,frames,start=len(frames.frames),stop=len(frames.frames));model='causal'
        cert=history/case/str(end)/'live-native/receipt';image=history/'causal-approved/causal_cover.id'
    else:
        covers=cv.Material([v for f in frames.records for v in f],end);model='static'
        cert=history/case/str(end)/'cover-existing/receipt';image=history/'cover-approved/covering_history.id'
    base=root/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id'
    return Material(s,frames,archive,covers,model,cert,bytes.fromhex(image.read_text().strip()),bytes.fromhex(base.read_text().strip()))


def context(m,kind):
    return [m.receipt.read_bytes(),verified_journal(m.s.host,m.s.images[kind],m.s.receipts[kind]),caps.encode(m.s.signature)]


def authenticate(m,kind,requests,ctx):
    require(type(ctx) is list and len(ctx)==3 and all(type(v) is bytes for v in ctx),'invalid single original issuer context')
    data=caps.encode([ctx[0],ctx[1],caps.decode(ctx[2])]);s=m.s
    if m.model=='causal':return causal.opened(kind,s.trust,m.image,s.images[kind],s.host,s.notes,requests,data)
    return cv.open_source(kind,s.trust,m.image.hex(),m.base_image,s.images[kind],s.host,s.notes,requests,data),None


def view(layout,s,band):
    if hasattr(layout,'head'):return layout
    def copy(node):
        if node is None:return None
        return Native(node.count,node.digest,layout.keys[node.first],layout.keys[node.stop-1],copy(node.left),copy(node.right))
    return PackedView(SimpleNamespace(raw_hashes={p:h for _,p,h in layout.rows}),
                      index.Head(band.size,band.count,band.digest,copy(layout.root)))


def anchors(covers,i):
    n=len(covers.bands);at=[i,n-1];require(0<=i<n-1,'the selected old cover must precede the terminal')
    tree=covers.catalogue.at(n);other=[]
    def here(j,width,used):
        if used:return covers.bands[j].leaf()
        h=tree.subroot(j,width);other.append(h);return h
    require(cv._paths(n,at,here)==tree.root,'unexpected actual covering catalogue')
    return [i,covers.bands[i].wire(),covers.bands[-1].wire(),b''.join(other)]


def anchor_read(count,root,stop,max_window,wire):
    i,old,new,siblings=wire
    require(uint(i) and i<count-1,'old cover outside genuine catalogue')
    a,b=cv.Band.parse(old),cv.Band.parse(new,max_window=max_window)
    r=Reader(siblings);leaves={i:a.leaf(),count-1:b.leaf()}
    require(cv._paths(count,[i,count-1],lambda j,w,v:leaves[j] if v else r.take(32))==root,'different authenticated cover pair');r.done()
    require(a.size<b.size==stop and a.count<=b.count,'different ordered source partition')
    return a,b


def annotation(s,start,stop):
    groups=defaultdict(list)
    for j,labels in enumerate(s.labels[start:stop]):
        for k in set(labels):groups[route(k)].append(j)
    return [[k.to_bytes(32,'big'),pos] for k,pos in sorted(groups.items())]


def propose(s,start,raw,advice,hashes):
    if advice is None:
        with policy(s.reader,s.wasm,s.trust.policy) as mapper:labels=mapper(raw)
        keys=[{route(k) for k in group} for group in labels]
    else:
        require(type(advice) is list,'invalid proposed source annotations');keys=[set() for _ in raw];previous=None
        for wire,positions in advice:
            require(type(wire) is bytes and len(wire)==32 and (previous is None or previous<wire)
                    and type(positions) is list and positions and positions==sorted(set(positions))
                    and all(uint(p) and p<len(raw) for p in positions),'unordered proposed group');previous=wire
            k=int.from_bytes(wire,'big')
            for j in positions:keys[j].add(k)
    return sorted((k,start+j,hashes[start+j]) for j,row in enumerate(keys) for k in row)


def partition(qs,rows,seam):
    by_key=defaultdict(list)
    for k,p,_ in rows:by_key[k].append(p)
    return partition_positions(qs,by_key,seam)


def partition_positions(qs,by_key,seam):
    earlier=[];uses=[];late=[]
    for k,lo,hi,last in qs:
        found=by_key.get(k,());a,b=bisect_left(found,max(lo,seam)),bisect_left(found,hi)
        hits=found[max(a,b-1) if last else a:b] if hi>seam else []
        late.append(hits)
        if lo<min(hi,seam) and not(last and hits):uses.append(len(earlier));earlier.append((k,lo,min(hi,seam),last))
        else:uses.append(None)
    return earlier,uses,late


def certified_views(native,end,kind,questions,proof):
    views,clocks=issued.verify_with_clocks(native,sorted({end.epoch}|{q[0] for q in questions}),proof)
    require(clocks[end.epoch]==end.chain,'different certified original issuance clock')
    return windows.parameters(kind,native,views,questions,end.size,end.raw)


def build(m,kind,qs,i,explicit):
    s,covers=m.s,m.covers;last=m.frames.cuts[-1];band,finish=covers.bands[i],covers.bands[-1]
    before=view(covers.layouts[i],s,band);after=view(covers.layouts[-1],s,finish)
    ids=sorted({last.epoch}|{q[0] for q in qs});observed={e:s.views[kind][e] for e in ids}
    normalized,pins=windows.parameters(kind,s.sources[kind],observed,qs,last.size,last.raw)
    seam=band.size;raw=s.raw[seam:last.size];fresh=sorted((route(k),seam+j,TreeHash.leaf(r))
        for j,(r,g) in enumerate(zip(raw,s.labels[seam:last.size],strict=True)) for k in set(g))
    older,_,_=partition(normalized,fresh,seam)
    prefix=compact.compact(before.head,older,before.prove(older,s.raw[:seam])) if older else None
    edit=(edits.generate(before,after,fresh) if fresh else rebracket.build(before,after))
    actual=bytearray();ranks._raw_packet(s.tree.at(last.size),ranks._params(last.size,pins),list(range(seam,last.size)),pins,actual)
    return [b'MXcover1',anchors(covers,i),s.catalogues[kind].prove(ids),bytes(actual),list(raw),
            annotation(s,seam,last.size) if explicit else None,edit,prefix]


def read(m,kind,qs,opened,window,packet,*,metadata=False):
    require(type(packet) is list and len(packet)==8 and packet[0]==b'MXcover1','bad earlier-cover suffix packet')
    end,n,root,native=opened;a,b=anchor_read(n,root,end.size,window,packet[1]);seam,stop=a.size,b.size
    normal,pins=certified_views(native,end,kind,qs,packet[2]);raw=packet[4]
    require(type(raw) is list and len(raw)==stop-seam and all(type(v) is bytes for v in raw),'actual suffix not contiguous')
    points=list(range(seam,stop));hashes={p:TreeHash.leaf(v) for p,v in zip(points,raw,strict=True)}
    r=Reader(packet[3]);raw_hashes=ranks._read_raw(stop,ranks._params(stop,pins),points,pins,hashes,r);r.done()
    inputs=propose(m.s,seam,raw,packet[5],hashes)
    got=edits.verify(a,stop,inputs,packet[6]) if inputs else rebracket.read(a,packet[6])
    require(got==(b.count,b.digest),'proposed suffix labels do not reproduce the later authentic sorted source')
    earlier,uses,tails=partition(normal,inputs,seam)
    if earlier:old=index.read(a,earlier,packet[7])
    else:require(packet[7] is None,'extra prefix response');old=()
    result=tuple((old[i] if i is not None else ())+tuple((p,raw[p-seam]) for p in group) for i,group in zip(uses,tails,strict=True))
    if not metadata:return result
    return result,dict(seam=seam,stop=stop,checked_source_rows=len(inputs),raw_records_read=len(raw),raw_bytes=sum(map(len,raw)),
                       merkle_path_bytes=len(packet[3]),rfc_joins=raw_hashes,active_prefix_questions=len(earlier),
                       tail_returned=sum(map(len,tails)),prefix_returned=sum(len(old[i]) for i in uses if i is not None),
                       edit_bytes=len(packet[6]),prefix_proof_bytes=len(caps.encode(packet[7])),
                       annotation_bytes=len(caps.encode(packet[5])) if packet[5] is not None else 0)
