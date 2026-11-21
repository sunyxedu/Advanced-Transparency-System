"""Detached queries using a pinned source catalogue and an independently produced older global directory."""

from bisect import bisect_right
from dataclasses import dataclass
from io import BytesIO
import cbor2

import block_catalogue as cat
import checkpoint_service as service
import compact_checkpoint_query as cold
import compact_history_read as compact
from ct_balance_log import route
from ct_semantic_index import key_bytes,verified_journal
import fork_checkpoint as fork
import lagged_view as lag
import nested_postings as hist
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from vindex_history import window


@dataclass(frozen=True,slots=True)
class Head:
    stages:lag.Anchors
    raw:bytes
    catalogue:bytes


def anchor_path(catalogue,epoch):
    if epoch==0 or epoch==len(catalogue.records):
        return None
    return [catalogue.records[epoch-1].wire(),catalogue.open_range(epoch-1,epoch)]


def connect(stages,source,inner,peaks,anchor):
    require(len(inner)==117 and inner[:41]==b"CPCAT001"+stages.policy+bytes([11])
            and int.from_bytes(inner[41:49],"big")==stages.size and int.from_bytes(inner[113:],"big")==stages.epochs,
            "wrong source catalogue journal")
    require(source==fork.source_journal(stages.policy,stages.size,stages.epochs,stages.final_chain),"different source prefix")
    root=inner[81:113]
    raw=cat.original_root(stages.size,inner[49:81],peaks)
    a=stages.start_epoch
    if a==0 or a==stages.epochs:
        require(anchor is None,"redundant stable epoch opening")
        if a:
            require(stages.state.raw==raw,"different raw root at the same epoch")
    else:
        require(type(anchor) is list and len(anchor)==2,"missing stable epoch opening")
        rec=cat.Record.decode(anchor[0])
        require(rec.epoch==a and rec.base+rec.count==stages.state.size and rec.chain==stages.initial_chain,
                "older directory belongs to another source stream")
        cat.read_range(stages.epochs,root,a-1,[rec],anchor[1])
    return Head(stages,raw,root)


def certified(host,policy,mode,source_image,source_receipt,view_image,view_receipt,peaks,anchor,
              *,catalogue_image=None,catalogue_receipt=None,fork_anchor=False):
    source=verified_journal(host,source_image,source_receipt)
    if catalogue_receipt is None:
        require(catalogue_image is None and source[:8]==b"CPSCAT01","missing fused source catalogue")
        source,inner=source[8:92],source[92:]
    else:
        side=verified_journal(host,catalogue_image,catalogue_receipt)
        require(len(source)==84 and side[:92]==b"CPVIEW01"+source,"different catalogue and original source receipts")
        inner=side[92:]
    if fork_anchor:
        older=fork.certified(host,view_image,view_receipt,policy,mode)
        stages=lag._anchors(source,policy,mode,older.state,older.epoch,older.chain)
    else:
        view=verified_journal(host,view_image,view_receipt) if view_receipt is not None else None
        stages=lag.anchors(source,view,policy,mode)
    return connect(stages,source,inner,peaks,anchor)


def covered(catalogue,m,low,high):
    first=max(low,m)
    if first>=high:
        return 0,0
    return bisect_right(catalogue.ends,first),bisect_right(catalogue.ends,high-1)+1


def encode(archive,catalogue,pin,key,low,high,latest):
    window(0,pin,low,high,latest)
    m=archive.state.size
    require(archive.start==0 and pin<=catalogue.size and key_bytes(key),"invalid catalogue query")
    q=route(key)
    a,b=covered(catalogue,m,low,high)
    claimed=None
    if latest:
        for j in range(b-1,a-1,-1):
            n=catalogue.maps[j].node(q)
            if n:
                hits=hist.read((n.ref,),low,high,True,hist.prove((n,),low,high,True))
                if hits:
                    claimed=hits[-1][0]
                    break
        if claimed is None and low<min(high,m):
            evidence=archive.evidence(m,key,low,min(high,m),True)
            hits=service.indexed(archive.p,archive.mode,archive.state,key,low,min(high,m),True,evidence.index)
            if hits: claimed=hits[0][0]
    lo=claimed if claimed is not None else low
    old=cold.encode(archive,m,key,lo,min(high,m),False) if lo<min(high,m) else None
    a,b=covered(catalogue,m,lo,high)
    tail=None
    roots=[]
    if a<b:
        entries=[]
        for j in range(a,b):
            entries.append([catalogue.records[j].wire(),catalogue.maps[j].open(q)])
            n=catalogue.maps[j].node(q)
            if n is not None: roots.append(n)
        tail=[a,entries,catalogue.open_range(a,b)]
    refs=tuple(n.ref for n in roots)
    tape=hist.prove(roots,lo,high,False)
    payloads=tuple(archive.records[i] for i,_ in hist.read(refs,lo,high,False,tape))
    v,proof=compact.packet(refs,lo,high,tape,payloads)
    bridge=b"".join(consistency_path(archive.tree.at(catalogue.size),pin))
    return cbor2.dumps([b"CVCOLD01",bridge,claimed,old,tail,v,proof,payloads],canonical=True)


def read(p,head,pin,original,key,low,high,latest,packet):
    a=head.stages
    window(0,pin,low,high,latest)
    require(type(packet) is bytes and pin<=a.size and key_bytes(key),"invalid catalogue time window")
    stream=BytesIO(packet)
    data=cbor2.load(stream)
    require(not stream.read(1) and type(data) is list and len(data)==8 and data[0]==b"CVCOLD01","invalid catalogue packet")
    _,bridge,claimed,old,tail,v,proof,raw=data
    verify_consistency(pin,a.size,original,head.raw,cold.digests(bridge))
    require(claimed is None or latest and type(claimed) is int and low<=claimed<high,"invalid latest claim")
    lo=claimed if claimed is not None else low
    m=a.state.size
    left=()
    if lo<min(high,m):
        left=cold.read(p,a.mode,a.state,m,a.state.raw,key,lo,min(high,m),False,old)
    else:
        require(old is None,"unused archived response")
    selected=[]
    if max(lo,m)<high:
        require(type(tail) is list and len(tail)==3,"missing certified blocks")
        first,entries,siblings=tail
        require(type(first) is int and first>=a.start_epoch and type(entries) is list and
                0<len(entries)<=a.epochs-first,"invalid catalogue block extent")
        require(all(type(e) is list and len(e)==2 for e in entries),"invalid block map framing")
        records=[cat.Record.decode(e[0]) for e in entries]
        cat.read_range(a.epochs,head.catalogue,first,records,siblings)
        x,y=records[0],records[-1]
        require(x.base<=max(lo,m)<x.base+x.count and y.base<high<=y.base+y.count and
                all(l.base+l.count==r.base for l,r in zip(records,records[1:])),"incomplete original interval")
        q=route(key)
        for rec,e in zip(records,entries,strict=True):
            selected.extend(cat.read_map(rec,q,e[1]))
    else:
        require(tail is None,"unused source catalogue opening")
    result=tuple(left)+tuple(compact.read(tuple(selected),lo,high,proof,raw,a.size.bit_length()+2,v))
    if latest:
        require((not result if claimed is None else len(result)==1 and result[0][0]==claimed),"incomplete latest proof")
    return result
