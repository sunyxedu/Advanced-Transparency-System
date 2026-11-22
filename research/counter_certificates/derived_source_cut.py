"""Open an exact normalized historical prefix of an already certified stateful original source."""

from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import checkpoint_manifest as manifest
from checkpoint_buffer import compact_ref
from ct_cold_disclosure import TreeHash
from detached_graph_read import signed_link
import external_prefix_caps as caps
import fork_checkpoint as carry
from monotone_graph import Reader
import nested_postings as history
from packed_digit_runs import require
from rfc_source_batch import aligned_widths,fold,push_aligned
import shared_manifest_source as original
from vindex_history import digest,uint


def _statement(policy,base,n,k,tiles,names):
    raw=sha256(b"CPRAWS01"+pack(">I",len(tiles))+b"".join(tiles)).digest()
    return b"CPSRC001"+policy+pack(">QQI",base,n,k)+raw+names


def _truncated(ref,cut,children):
    if ref.last<cut:
        return ref
    if ref.first>=cut:
        return None
    left,right=children(ref)
    # The host's group is the RFC binary tree over the group's chronological occurrences.
    require(left.count==1<<((ref.count-1).bit_length()-1) and history.join(left,right)==ref,
            "the crossing group is not an original source branch")
    a,b=_truncated(left,cut,children),_truncated(right,cut,children)
    return history.join(a,b) if a and b else a or b


def _raw_piece(base,width,cut,extract,inside):
    if base+width<=cut or base>=cut:
        value=extract(base,width)
        require(digest(value),"missing native tile digest")
        if base<cut:
            inside.append(value)
        return value
    left=_raw_piece(base,width//2,cut,extract,inside)
    right=_raw_piece(base+width//2,width//2,cut,extract,inside)
    return TreeHash.join(left,right)


def evidence(archive,cut):
    base=0
    frames=[]
    paths=bytearray()
    raw=[]
    tree=archive.tree.at(archive.views["ordinary"][-1].size)
    for j,end in enumerate(v.size for v in archive.views["ordinary"][1:]):
        active=base<cut<=end
        header,handles=original.stored_frame(archive,j,base,end,rows=active)
        if active:
            entries=bytearray()
            for key,node in handles:
                entries.extend(key.to_bytes(32,"big")+compact_ref(node.ref))
                nodes={node.ref:node}
                def expose(ref):
                    left,right=nodes.pop(ref).children
                    nodes[left.ref],nodes[right.ref]=left,right
                    paths.extend(compact_ref(left.ref)+compact_ref(right.ref))
                    return left.ref,right.ref
                _truncated(node.ref,cut,expose)
            names=bytes(entries)
            start=base
            for width in aligned_widths(base,end):
                if start<cut<start+width:
                    def expose_raw(a,w):
                        value=tree.subroot(a,w)
                        raw.append(value)
                        return value
                    _raw_piece(start,width,cut,expose_raw,[])
                start+=width
        else:
            names=header.names
        frames.append([header.count,header.groups,list(header.tiles),names])
        base=end
    require(uint(cut) and 0<cut<=base,"cut outside certified original history")
    return [b"CPcut001",frames,bytes(paths),raw]


def verify(trust,journal,signed,cut,packet,notes=None):
    require(type(journal) is bytes and len(journal)==84 and journal[:40]==b"CPCARRY1"+trust.policy,
            "wrong opted-in source journal")
    end=int.from_bytes(journal[40:48],"big")
    epochs=int.from_bytes(journal[48:52],"big")
    require(uint(cut) and 0<cut<=end and type(packet) is list and len(packet)==4 and packet[0]==b"CPcut001"
            and type(packet[1]) is list and 0<epochs==len(packet[1])<1<<trust.bits and type(packet[2]) is bytes
            and type(packet[3]) is list and all(map(digest,packet[3])),"incorrect derived source witness")
    decoded=Reader(packet[2])
    chunk=iter(packet[3]);peaks=[]
    head=carry.EMPTY_CHAIN
    base=0
    result=None
    for i,row in enumerate(packet[1],1):
        require(type(row) is list and len(row)==4,"unrecognized original frame")
        size,terms,tiles,names=row
        require(uint(size) and 0<size<=1<<20 and base+size<1<<64 and uint(terms) and terms<1<<32
                and type(tiles) is list and len(tiles)==len(aligned_widths(base,base+size))
                and all(map(digest,tiles)) and type(names) is bytes,"invalid original frame metadata")
        if base<cut<=base+size:
            r=Reader(names)
            rows=original._groups(r,terms)
            r.done()
            old=manifest.Manifest(trust.policy,base,size,tuple(tiles),tuple(rows))
            old_statement=old.statement()
            def next_pair(_):
                return original._ref(decoded),original._ref(decoded)
            selected=[]
            for key,ref in rows:
                truncated=_truncated(ref,cut,next_pair)
                if truncated is not None:
                    selected.append((key,truncated))
            inside=[]
            start=base
            for width,root in zip(aligned_widths(base,base+size),tiles,strict=True):
                if start+width<=cut:
                    inside.append(root)
                elif start<cut:
                    require(_raw_piece(start,width,cut,lambda a,w:next(chunk,None),inside)==root,
                            "inconsistent original raw tile opening")
                start+=width
            prefix=manifest.Manifest(trust.policy,base,cut-base,tuple(inside),tuple(selected))
            short=list(peaks)
            for w,node in zip(aligned_widths(base,cut),inside,strict=True):
                push_aligned(short,w,node)
            result=(carry.source_journal(trust.policy,cut,i,carry.append(head,prefix.statement())),
                    fold(tuple(v for _,v in short)),prefix)
        else:
            require(digest(names),"unopened original group list needs its committed digest")
            old_statement=_statement(trust.policy,base,size,terms,tiles,names)
        head=carry.append(head,old_statement)
        for w,node in zip(aligned_widths(base,base+size),tiles,strict=True):
            push_aligned(peaks,w,node)
        base+=size
    decoded.done()
    require(next(chunk,None) is None and base==end and head==journal[52:] and result is not None,
            "witness does not open the whole approved original source")
    raw_root=fold(tuple(v for _,v in peaks))
    if type(signed) is list and len(signed)==2:
        from shared_window_genesis_head import read_digest
        n,h=read_digest(trust.origin,end,raw_root,signed,notes)
    else:
        n,h=signed_link(trust.origin,signed,SimpleNamespace(size=end,raw=raw_root),notes)
    return result,(n,h)


def cold(trust,host,notes,cut,value):
    require(type(value) is list and len(value)==4 and value[0]==b"CPterm01" and type(value[1]) is bytes,
            "invalid derived original source envelope")
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"original.receipt"
        path.write_bytes(value[1])
        attested=original.authenticate(trust,path,host)
    journal=carry.source_journal(trust.policy,attested.size,attested.epochs,attested.target)
    return verify(trust,journal,value[2],cut,value[3],notes)
