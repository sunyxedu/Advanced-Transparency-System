"""Compile and read one age-sensitive validity catalogue under the original raw or historical BI/BG2 issuer."""

from dataclasses import dataclass
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from fork_checkpoint import source_journal
from monotone_graph import Reader,field
from packed_digit_runs import require
from pascal_source_native import old_shape
import rank_envelope_batch as ranks
from rfc_source_batch import aligned_widths
import shared_issuance_cover as issued
import shared_window_genesis_head as signed
import snapshot_window_service as views
import sorted_edit_raw_service as raw_service
from validity_history import read as read_windows


def compile_input(mode,s,m,old,store,priors,*,bh_image=None,bh=None):
    cut=m.cuts[-1]; parent=bytes(32);refs=()
    layout=int(store.uniform)
    data=bytearray(b'AVinpt01'+bytes([mode,layout])+m.policy+pack('>IQI',cut.epoch,cut.size,cut.count))
    if mode==0:
        a=flat.Anchor.parse(bh)
        require(a.last==cut and a.policy==m.policy and a.catalogue==m.catalogue.root(),'different original flat source profile')
        refs=a.certified;parent=bh_image
        data.extend(bh_image+field(bh))
    elif mode==1:
        require(1<=len(priors)<=2,'no original source authority')
        refs=tuple((i,sha256(j).digest()) for i,j in priors)
        data.extend(bytes([len(refs)])+b''.join(i+field(j) for i,j in priors))
    else:require(mode==2 and not priors,'unknown source relation')
    ids={}
    for i,(k,p,v) in enumerate(store.rows):
        data.extend(k.to_bytes(32,'big')+pack('>Q',p)+v);ids[k,p]=i
    if mode==0:
        actual,tape,leaves=old_shape(old)
        require(actual==(cut.count,cut.digest) and leaves==[old.terms[k,p] for k,p,_ in store.rows],'different authenticated leaf order')
        data.extend(tape)
    else:
        for t,rows in enumerate(m.records):
            start,end=m.cuts[t].size,m.cuts[t+1].size
            groups=[(k,list(items)) for k,items in groupby(rows,key=lambda x:x[0])]
            data.extend(pack('>II',end-start,len(groups)))
            at=start
            for width in aligned_widths(start,end):
                data.extend(s.tree.at(end).subroot(at,width));at+=width
            for k,items in groups:
                data.extend(k.to_bytes(32,'big')+pack('>I',len(items)))
                data.extend(b''.join(pack('>I',ids[k,p]) for _,p,_ in items))
    data.extend(b''.join(pack('>I',i) for i in store.order))
    journal=(b'AVcore01' if mode==2 else b'AVclm001')+bytes([mode,layout])+parent+m.policy
    journal+=pack('>IQ',cut.epoch,cut.size)+cut.raw+cut.chain+pack('>IIQ',cut.count,len(store.keys),len(store.objects))+store.root
    if mode!=2: journal+=bytes([len(refs)])+b''.join(i+j for i,j in refs)
    return bytes(data),journal


@dataclass(frozen=True)
class Approved:
    end:object
    native:object
    count:int
    uniform:bool
    root:bytes


def authenticate(kind,trust,image,bh_image,native_image,host,notes,requests,context):
    parts=caps.decode(context)
    require(type(parts) is list and len(parts)==(2 if kind=='raw' else 3),'malformed historical context')
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/'validity.receipt';f.write_bytes(parts[0]);data=verified_journal(host,image,f)
    return bind(kind,trust,bh_image,native_image,notes,requests,parts,data)


def bind(kind,trust,bh_image,native_image,notes,requests,parts,verified):
    r=Reader(verified);require(r.take(8)==b'AVclm001','missing original endorsement')
    source,fmt=r.number(1),r.number(1)
    require(source in (0,1) and fmt in (0,1) and r.take(32)==(bh_image if source==0 else bytes(32)) and
            r.take(32)==trust.policy and trust.parts[2]==2,'different source, policy, or layout')
    end=SimpleNamespace(epoch=r.number(4),size=r.number(8),raw=r.take(32),chain=r.take(32))
    p,d,n=r.number(4),r.number(4),r.number(8);root=r.take(32)
    k=r.number(1);require(1<=k<=2 and 0<end.epoch<=end.size and d<=p and n==1+p+2*d,'unlicensed history size')
    refs=tuple((r.take(32),r.take(32)) for _ in range(k));r.done()
    if kind=='raw':
        require(refs==((trust.raw_image,sha256(source_journal(trust.policy,end.size,end.epoch,end.chain)).digest()),),
                'wrong original cumulative mapper')
        signed.read_digest(trust.origin,end.size,end.raw,parts[1],notes);native=None
    else:
        prior=parts[1]
        if prior[:8]==b'ASold001':
            prior=views.expand_endpoint(kind,trust,requests,prior,end.size,end.epoch,end.chain,end.raw)
        native=flat.bind_authorities(kind,trust,native_image,prior,trust.policy,end,refs,parts[2],notes)
    return Approved(end,native,n,bool(fmt),root)


def build(s,m,table,kind,requests,*,compact=False):
    end=m.cuts[-1]
    if kind=='raw':
        normalized,pins,_=raw_service.parameters(requests,end);original=[]
    else:
        epochs=sorted({end.epoch,*[q[0] for q in requests]})
        normalized,pins=views.parameters(kind,s.sources[kind],{i:s.views[kind][i] for i in epochs},requests,end.size,end.raw)
        original=s.catalogues[kind].prove(epochs)
    edges=bytearray()
    ranks._raw_packet(s.tree.at(end.size),ranks._params(end.size,pins),(),pins,edges)
    if compact:
        from validity_window_packet import build as shared
        body=shared(table,normalized,s.raw)
    else:
        body=table.build(normalized,s.raw)
    return [b'AVserve1',original,bytes(edges),body]


def read(kind,approved,requests,packet):
    require(type(packet) is list and len(packet)==4 and packet[0]==b'AVserve1','incorrect historical request')
    _,original,links,proof=packet
    end=approved.end
    if kind=='raw':
        require(original==[],'unexpected auxiliary authority')
        norm,pins,_=raw_service.parameters(requests,end)
    else:
        epochs=sorted({end.epoch,*[q[0] for q in requests]})
        native,_=issued.verify_with_clocks(approved.native,epochs,original)
        norm,pins=views.parameters(kind,approved.native,native,requests,end.size,end.raw)
    r=Reader(links)
    ranks._read_raw(end.size,ranks._params(end.size,pins),(),pins,{},r);r.done()
    if type(proof) is list and proof and proof[0]==b'AVquery2':
        from validity_window_packet import read as shared
        return shared(approved.count,approved.root,approved.uniform,norm,proof,end.size)
    return read_windows(approved.count,approved.root,approved.uniform,norm,proof)
