"""Serve original pins using a recent source receipt, an older view, and authenticated manifest suffixes."""

from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from struct import pack
import cbor2

import checkpoint_manifest as cm
import checkpoint_service as service
import compact_checkpoint_query as cold
import compact_history_read as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes,verified_journal
import fork_checkpoint as fork
import nested_postings as hist
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
import rfc_source_batch as rfc
import view_certificate as pair
from vindex_history import digest,window


@dataclass(frozen=True,slots=True)
class Anchors:
    policy: bytes
    mode: int
    state: service.State
    start_epoch: int
    initial_chain: bytes
    size: int
    epochs: int
    final_chain: bytes


def _anchors(source,policy,mode,state,start_epoch,chain):
    require(mode in (4,5,6,7,9) and digest(policy) and type(source) is bytes and len(source)==84
            and source[:40]==b"CPCARRY1"+policy,"invalid current source checkpoint")
    epochs=int.from_bytes(source[48:52],"big")
    size=int.from_bytes(source[40:48],"big")
    require(0<epochs<=size,"invalid source counters")
    require(start_epoch<=epochs and state.size<=size and (start_epoch==epochs)==(state.size==size),
            "view ahead of the source checkpoint")
    if start_epoch==epochs:
        require(chain==source[-32:],"different source stream at the same epoch")
    return Anchors(policy,mode,state,start_epoch,chain,size,epochs,source[-32:])


def anchors(source,view,policy,mode):
    if view is None:
        state,start_epoch,chain=service.genesis(mode),0,fork.EMPTY_CHAIN
    else:
        require(type(view) is bytes and len(view)>=92,"short view certificate")
        embedded=view[8:92]
        old=pair.joined(embedded,view,policy,mode)
        state,start_epoch,chain=old.state,old.epochs,embedded[-32:]
    return _anchors(source,policy,mode,state,start_epoch,chain)


def certified(host,source_image,view_image,source_receipt,view_receipt,policy,mode,*,fork_anchor=False):
    source=verified_journal(host,source_image,source_receipt)
    if fork_anchor:
        require(view_receipt is not None,"missing original directory receipt")
        older=fork.certified(host,view_image,view_receipt,policy,mode)
        return _anchors(source,policy,mode,older.state,older.epoch,older.chain)
    view=verified_journal(host,view_image,view_receipt) if view_receipt is not None else None
    return anchors(source,view,policy,mode)


@dataclass(slots=True)
class Block:
    manifest: cm.Manifest
    statement: bytes
    entries: bytes
    by_key: dict

    @classmethod
    def from_rows(cls,m,rows):
        require(tuple((k,n.ref) for k,n in rows)==m.rows,"wrong source history handles")
        return cls(m,m.statement(),m.entries(),dict(rows))

    @property
    def weight(self):
        return 1+len(self.manifest.roots)+len(self.manifest.rows)


def intersect(base,end,lo,hi):
    return max(base,lo)<min(end,hi)


def open_tail(archive,blocks,pin,key,low,high,latest):
    window(0,pin,low,high,latest)
    m=archive.state.size
    require(archive.start==0 and key_bytes(key),"invalid stable archive")
    full_key=route(key)
    selected=[b.by_key[full_key] for b in blocks if full_key in b.by_key and
              intersect(b.manifest.base,b.manifest.base+b.manifest.count,low,high)]
    claimed=None
    if latest:
        refs=tuple(n.ref for n in selected)
        hits=hist.read(refs,low,high,True,hist.prove(selected,low,high,True))
        if hits:
            claimed=hits[0][0]
        elif low<min(m,high):
            proof=archive.evidence(m,key,low,min(m,high),True)
            old=service.indexed(archive.p,archive.mode,archive.state,key,low,min(m,high),True,proof.index)
            claimed=old[0][0] if old else None
    first=low if claimed is None else claimed
    old_packet=cold.encode(archive,m,key,first,min(m,high),False) if first<min(m,high) else None
    peaks=b"".join(cm.starting_peaks(archive.tree,m)) if m<pin else b""
    cover=m
    tail=[]
    roots=[]
    for b in blocks:
        start=b.manifest.base
        stop=start+b.manifest.count
        raw=None
        if start<pin:
            raw=b"".join(b.manifest.roots)
            cover=stop
        entries=None
        if intersect(start,stop,first,high):
            entries=b.entries
            if full_key in b.by_key:
                roots.append(b.by_key[full_key])
        tail.append([b.statement,raw,entries])
    bridge=consistency_path(archive.tree.at(cover),pin)
    tape=hist.prove(roots,first,high,False)
    refs=tuple(n.ref for n in roots)
    payloads=tuple(archive.records[i] for i,_ in hist.read(refs,first,high,False,tape))
    version,packet=compact.packet(refs,first,high,tape,payloads)
    return cbor2.dumps([b"CPLAG001",peaks,b"".join(bridge),claimed,old_packet,tail,version,packet,payloads],canonical=True)


def source_heads(entries,k,base,end,expected,key):
    require(type(entries) is bytes and k*73<=len(entries)<=k*89 and
            sha256(b"CPGRPS01"+pack(">I",k)+entries).digest()==expected,"incomplete source key list")
    stream=BytesIO(entries)
    result=[]
    for _ in range(k):
        name=int.from_bytes(compact.take(stream,32),"big")
        head=compact.ref(stream)
        require(base<=head.first<=head.last<end,"source head outside its block")
        if name==key:
            result.append(head)
    require(not stream.read(1) and len(result)<=1,"unbound or repeated full-key source entry")
    return result


def read(p,auth,pin,original,key,low,high,latest,packet):
    window(0,pin,low,high,latest)
    require(type(auth) is Anchors and type(packet) is bytes and key_bytes(key) and pin<=auth.size,"invalid manifest-tail request")
    stream=BytesIO(packet)
    fields=cbor2.load(stream)
    require(not stream.read(1) and type(fields) is list and len(fields)==9 and fields[0]==b"CPLAG001","invalid tail framing")
    _,frontier,bridge,claimed,old_packet,tail,version,history,raw=fields
    require(claimed is None or latest and type(claimed) is int and low<=claimed<high,"invalid claimed latest")
    require(type(tail) is list and len(tail)==auth.epochs-auth.start_epoch,"wrong number of manifest headers")
    m=auth.state.size
    first=low if claimed is None else claimed
    left=()
    if first<min(m,high):
        left=cold.read(p,auth.mode,auth.state,m,auth.state.raw,key,first,min(m,high),False,old_packet)
    else:
        require(old_packet is None,"unused older-directory proof")
    old_peaks=cold.digests(frontier)
    peaks=[]
    if m<pin:
        sizes=[1<<j for j in reversed(range(m.bit_length())) if m&(1<<j)]
        require(len(old_peaks)==len(sizes) and rfc.fold(old_peaks)==auth.state.raw,"wrong earlier raw frontier")
        peaks=list(zip(sizes,old_peaks,strict=True))
    else:
        require(not old_peaks,"unneeded earlier raw frontier")
    base=cover=m
    chain=auth.initial_chain
    full_key=route(key)
    heads=[]
    for block in tail:
        require(type(block) is list and len(block)==3,"invalid tail block")
        public,forest,entries=block
        require(type(public) is bytes and len(public)==124 and public[:40]==b"CPSRC001"+auth.policy and
                int.from_bytes(public[40:48],"big")==base,"disconnected source manifest")
        n=int.from_bytes(public[48:56],"big")
        k=int.from_bytes(public[56:60],"big")
        end=base+n
        require(0<n<=1<<20 and end<=auth.size,"invalid original block extent")
        chain=fork.append(chain,public)
        if base<pin:
            roots=cold.digests(forest)
            widths=rfc.widths(n,rfc.phase(base,n))
            require(len(roots)==len(widths) and sha256(b"CPRAWS01"+pack(">I",len(roots))+forest).digest()==public[60:92],
                    "wrong original source forest")
            for width,h in zip(widths,roots,strict=True):
                while peaks and peaks[-1][0]==width:
                    h=TreeHash.join(peaks.pop()[1],h)
                    width*=2
                require(not peaks or peaks[-1][0]>width,"unaligned source frontier")
                peaks.append((width,h))
            cover=end
        else:
            require(forest is None,"unused original source forest")
        if intersect(base,end,first,high):
            heads.extend(source_heads(entries,k,base,end,public[92:],full_key))
        else:
            require(entries is None,"unused source key list")
        base=end
    require(base==auth.size and chain==auth.final_chain,"source and view histories do not meet")
    raw_root=rfc.fold([h for _,h in peaks]) if m<pin else auth.state.raw
    verify_consistency(pin,cover,original,raw_root,cold.digests(bridge))
    right=compact.read(tuple(heads),first,high,history,raw,auth.size.bit_length()+2,version)
    result=tuple(left)+tuple(right)
    if latest:
        require((not result if claimed is None else len(result)==1 and result[0][0]==claimed),"incomplete latest response")
    return result


def open_available(archive,blocks,source_size,pin,key,low,high,latest,project):
    """For a per-record projection, open only the queried raw residual against the signed checkpoint."""
    if pin<=source_size:
        return open_tail(archive,blocks,pin,key,low,high,latest)
    from ct_cold_disclosure import visit
    window(0,pin,low,high,latest)
    cut=archive.tree.at(pin)
    first=max(low,source_size)
    tail=None
    hit=False
    if first<high:
        values=tuple(archive.records[first:high])
        siblings=[]
        visit(pin,[(first,high)],lambda i,n:siblings.append(cut.subroot(i,n)),lambda _:None,lambda *_:None)
        tail=[values,b"".join(siblings)]
        if latest:
            hit=any(key in row for row in project(values))
    old=None
    stop=min(source_size,high)
    if low<stop and not (latest and hit):
        old=[archive.tree.at(source_size).root,b"".join(consistency_path(cut,source_size)),
             open_tail(archive,blocks,source_size,key,low,stop,latest)]
    return cbor2.dumps([b"CPRAWL01",old,tail],canonical=True)


def read_available(p,auth,pin,original,key,low,high,latest,packet,project):
    """The trusted project function must map each raw record independently of skipped records."""
    if pin<=auth.size:
        return read(p,auth,pin,original,key,low,high,latest,packet)
    from ct_certified_service import OriginalRange,replay
    window(0,pin,low,high,latest)
    require(key_bytes(key) and type(packet) is bytes,"invalid recent source request")
    stream=BytesIO(packet)
    data=cbor2.load(stream)
    require(not stream.read(1) and type(data) is list and len(data)==3 and data[0]==b"CPRAWL01","unknown raw extension")
    _,old,tail=data
    first=max(low,auth.size)
    right=()
    if first<high:
        require(type(tail) is list and len(tail)==2 and type(tail[0]) is list,"missing original suffix")
        right=replay(pin,original,key,first,high,OriginalRange(first,tuple(tail[0]),cold.digests(tail[1])),project)
    else:
        require(tail is None,"unused raw records")
    stop=min(auth.size,high)
    left=()
    if low<stop and not (latest and right):
        require(type(old) is list and len(old)==3 and digest(old[0]),"missing authenticated prefix")
        verify_consistency(auth.size,pin,old[0],original,cold.digests(old[1]))
        left=read(p,auth,auth.size,old[0],key,low,stop,latest,old[2])
    else:
        require(old is None,"unused stable history")
    answer=left+right
    return answer[-1:] if latest else answer


def open_stateful(archive,blocks,source_size,pin,key,low,high,latest):
    """Use the complete original dependency prefix for a policy with no certified local restart state."""
    window(0,pin,low,high,latest)
    if pin<=source_size or high<=source_size or low==high:
        return open_available(archive,blocks,source_size,pin,key,low,high,latest,None)
    from ct_cold_disclosure import visit
    cut=archive.tree.at(pin)
    siblings=[]
    visit(pin,[(0,high)],lambda a,n:siblings.append(cut.subroot(a,n)),lambda _:None,lambda *_:None)
    return cbor2.dumps([b"CPSTATE1",tuple(archive.records[0:high]),b"".join(siblings)],canonical=True)


def read_stateful(p,auth,pin,original,key,low,high,latest,packet,project_from_genesis):
    window(0,pin,low,high,latest)
    if pin<=auth.size or high<=auth.size or low==high:
        return read_available(p,auth,pin,original,key,low,high,latest,packet,None)
    from ct_certified_service import OriginalRange,replay
    require(type(packet) is bytes and key_bytes(key),"invalid stateful request")
    stream=BytesIO(packet)
    fields=cbor2.load(stream)
    require(not stream.read(1) and type(fields) is list and len(fields)==3 and fields[0]==b"CPSTATE1"
            and type(fields[1]) is list and len(fields[1])==high,"incomplete original dependency prefix")
    raw=OriginalRange(0,tuple(fields[1]),cold.digests(fields[2]))
    rows=replay(pin,original,key,0,high,raw,project_from_genesis)
    result=tuple(pair for pair in rows if low<=pair[0])
    return result[-1:] if latest else result
