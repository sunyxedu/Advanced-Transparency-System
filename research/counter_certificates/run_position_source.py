"""Source-bound coordinate-run catalogues with genuine old native issuances and RFC-authenticated bodies."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from alphabetic_source import expand_endpoint
from checkpoint_buffer import compact_ref
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import field
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion
import run_position_index as posts
import run_position_projection as projection
import shared_issuance_cover as issued
from shared_manifest_source import stored_frame
from shared_window_service import release
import snapshot_window_service as windows


ORIGIN=flat.Cut(0,0,TreeHash.empty,flat.INITIAL,0,posts.pat.EMPTY)


def cut_leaf(c):
    return TreeHash.leaf(b'RCcut001'+c.wire())


class Material:
    def __init__(self,s):
        self.policy=s.trust.policy
        self.store=posts.Archive()
        self.cuts=[ORIGIN]
        self.catalogue=Directory(TreeHash,True)
        self.frames=[]
        self.projection_work=projection.Work()
        self.units=[]
        self.witness_bytes=0
        views=s.views['ordinary']
        for t,(old,cur) in enumerate(zip(views,views[1:]),1):
            desc,rows=stored_frame(s,t-1,old.size,cur.size,rows=True)
            header=bytearray(pack('>II',desc.count,desc.groups)+b''.join(desc.tiles))
            proofs=bytearray()
            units=[]
            for k,node in rows:
                header.extend(k.to_bytes(32,'big')+compact_ref(node.ref))
                packet=projection.reveal(node)
                units.append((k,projection.decode(node.ref,packet,self.projection_work)))
                proofs.extend(packet)
            self.witness_bytes+=len(proofs)
            self.units.append(units)
            self.frames.append(bytes(header+proofs))
            n,digest=self.store.publish(t,units)
            chain=sha256(b'CPCHAIN1'+self.cuts[-1].chain+desc.statement).digest()
            cut=flat.Cut(t,cur.size,cur.raw,chain,n,digest)
            self.cuts.append(cut)
            self.catalogue.append_leaf(cut_leaf(cut))

    def job(self,priors):
        require(1<=len(priors)<=2,'one or two original submission assumptions required')
        witness=b'RCinput1'+self.policy+bytes([len(priors)])
        witness+=b''.join(image+field(journal) for image,journal in priors)
        witness+=pack('>I',len(self.frames))+b''.join(self.frames)
        claims=tuple((image,sha256(journal).digest()) for image,journal in priors)
        anchor=flat.Anchor(self.policy,self.cuts[-1],self.catalogue.root(),claims)
        return witness,b'RCclaim1'+anchor.wire()[8:]

    def opening(self,epoch):
        c=self.cuts[epoch]
        if epoch in (0,len(self.cuts)-1): return []
        return [c.count,c.digest,list(inclusion_path(self.catalogue.at(len(self.frames)),epoch-1))]


def routes(q,size):
    jobs=defaultdict(list)
    for k,lo,hi,last in q:
        jobs[k.to_bytes(32,'big')].append((size,lo,hi,last))
    return jobs


def build(s,material,kind,requests,mode='window'):
    last=material.cuts[-1]
    if kind=='raw':
        cover=last.epoch
        ids=[]
        pins={last.size:last.raw}
        normalized=[]
        for n,h,k,lo,hi,f in requests:
            require(0<=lo<=hi<=n<=last.size and pins.setdefault(n,h)==h,'invalid raw-only source window')
            normalized.append((route(k),lo,hi,f))
        old=b''
    else:
        cover=windows.choose(material.cuts,requests,mode)
        ids=sorted({r[0] for r in requests}|{cover})
        prior={i:s.views[kind][i] for i in ids}
        normalized,pins=windows.parameters(kind,s.sources[kind],prior,requests,last.size,last.raw)
        old=s.catalogues[kind].prove(ids)
    entries=posts.body(material.store,cover,s.tree.at(last.size),s.raw,routes(normalized,last.size),pins)
    return [b'RCquery1',cover,old,material.opening(cover),entries]


def bind(trust,kind,original,prior,statement,signature,notes,requests):
    require(statement[:8] in (b'RCclaim1',b'RCclaim2'),'unapproved coordinate source statement')
    ordinary='ordinary' if kind=='raw' else kind
    # Header and complete original issuer fields have the same checked ABI as the BH source.
    bridged=b'BHclaim1'+statement[8:]
    end=flat.Anchor.parse(bridged).last
    if prior.startswith(b'ASold001'):
        prior=expand_endpoint(ordinary,trust,requests if kind!='raw' else [],prior,end.size,end.epoch,end.chain,end.raw)
    return flat.bind(ordinary,trust,original,prior,bridged,signature,notes)


def read(kind,approved,requests,packet):
    require(type(packet) is list and len(packet)==5 and packet[0]==b'RCquery1','invalid coordinate-run query')
    _,cover,old,opening,component=packet
    end=approved.anchor.last
    require(type(cover) is int and 0<=cover<=end.epoch,'unknown coordinate release')
    if kind=='raw':
        require(cover==end.epoch and old==b'' and opening==[],'raw-only queries require the certified terminal cover')
        cut=end
        pins={end.size:end.raw}
        normalized=[]
        for n,h,name,lo,hi,f in requests:
            require(0<=lo<=hi<=n<=end.size and pins.setdefault(n,h)==h,'wrong raw-only pin')
            normalized.append((route(name),lo,hi,f))
    else:
        ids=sorted({r[0] for r in requests}|{cover})
        v,clocks=issued.verify_with_clocks(approved.native,ids,old)
        normalized,pins=windows.parameters(kind,approved.native,v,requests,end.size,end.raw)
        n,h,_=release(kind,v[cover])
        if cover in (0,end.epoch):
            require(not opening,'redundant known coordinate root')
            cut=ORIGIN if not cover else end
        else:
            require(len(opening)==3,'missing coordinate root')
            cut=flat.Cut(cover,n,h,clocks[cover],opening[0],opening[1])
            verify_inclusion(end.epoch,cover-1,cut_leaf(cut),approved.anchor.catalogue,tuple(opening[2]))
        require((cut.size,cut.raw,cut.chain)==(n,h,clocks[cover]),'different historical native issuer')
    require(all(hi<=cut.size for _,_,hi,_ in normalized),'query range outside selected coordinate cover')
    jobs=routes(normalized,end.size)
    values,work=posts.read_body(cut.digest,end.size,jobs,pins,component)
    return tuple(values[k.to_bytes(32,'big'),end.size,lo,hi,last] for k,lo,hi,last in normalized),work


def cold(kind,trust,image,original,host,notes,requests,context,packet,*,expected_tag=None):
    cert,prior,signed=caps.decode(context)
    with TemporaryDirectory() as scratch:
        file=Path(scratch)/'source.receipt'
        file.write_bytes(cert)
        statement=verified_journal(host,image,file)
    if expected_tag is not None:
        require(statement[:8]==expected_tag,'different registered coordinate source variant')
    return read(kind,bind(trust,kind,original,prior,statement,signed,notes,requests),requests,packet)
