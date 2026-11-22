"""Joint historical lookup under the unchanged payload-bearing OSlot checkpoint and unmodified native issuer."""

from pathlib import Path
from tempfile import TemporaryDirectory

import alphabetic_source as common
import authenticated_slot_kernel as fields
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader
import online_slot_dictionary as slot
from packed_digit_runs import require
import rank_envelope_batch as rank
import rank_inferred_batch as inferred
from rfc_catalog_query import inclusion_path,verify_inclusion
from run_position_index import Archive as RouteFormat, directory_read
from run_position_source import routes
import shared_issuance_cover as native
from shared_manifest_source import stored_frame
from shared_window_service import release
import single_posting_merkle as pat
import snapshot_window_service as windows


class Material:
    def __init__(self,s,frames):
        original=slot.Source('ordinary',s.sources['ordinary'])
        self.publisher=slot.Publisher(original,s.catalogues['ordinary'],s.tree,s.raw)
        for i,m in enumerate(frames):
            _,nodes=stored_frame(s,i,m.base,m.base+m.count,rows=True)
            self.publisher.publish(m,nodes)
        self.directories=self.publisher.map_roots
        self.cuts=[x.view for x in self.publisher.checkpoints]

    def get(self,e,k):
        p=self.directories[e]
        while type(p) is pat.Branch:
            p=p.right if pat.direction(k,p.bit) else p.left
        if p is None or p.key!=k:return None
        ref,side=self.publisher.key_sides[p.head]
        return self.publisher.postings[ref],side


def terms(claim,trust):
    r=Reader(claim)
    require(r.take(8)==b'OSseal01' and (r.take(32),r.take(32),r.take(32))==
            (trust.raw_image,trust.policy,trust.rules().scope),'different sealed native slot source')
    view=slot.View.parse(r.take(112))
    catalogue=r.take(32)
    authorities=tuple((r.take(32),r.take(32)) for _ in range(2))
    r.done()
    return view,catalogue,authorities


def bind(kind,trust,original,prior,claim,signed,notes,q):
    view,catalogue,authorities=terms(claim,trust)
    cut=flat.Cut(view.epoch,view.size,view.raw,view.chain,0,view.mapping)
    old=flat.Anchor(trust.policy,cut,catalogue,authorities)
    if prior.startswith(b'ASold001'):
        prior=common.expand_endpoint(kind,trust,q,prior,cut.size,cut.epoch,cut.chain,cut.raw)
    return flat.bind(kind,trust,original,prior,old.wire(),signed,notes)


def build(s,m,kind,q,mode):
    e=windows.choose(m.cuts,q,mode)
    idx=sorted({r[0] for r in q}|{e})
    v={i:s.views[kind][i] for i in idx}
    end=m.cuts[-1]
    qs,pins=windows.parameters(kind,s.sources[kind],v,q,end.size,end.raw)
    jobs=routes(qs,end.size)
    names=[int.from_bytes(k,'big') for k in jobs]
    directory=RouteFormat.directory_proof(m,e,names,derive_live=False)
    forest={}
    for key in jobs:
        obj=m.get(e,int.from_bytes(key,'big'))
        forest[key]=[obj[0]] if obj else []
    wanted={k:rank.batch_positions(forest[k],rs) for k,rs in jobs.items()}
    records,work=inferred.encode(s.tree.at(end.size),forest,jobs,wanted,pins,s.raw,derive_roots=True,bulk=True)
    path=[] if e in (0,end.epoch) else [m.cuts[e].mapping,list(inclusion_path(m.publisher.history.at(end.epoch),e-1))]
    return [b'OBquery1',e,s.catalogues[kind].prove(idx),path,directory,records],work


def read(kind,approved,q,packet):
    require(type(packet) is list and len(packet)==6 and packet[0]==b'OBquery1','invalid OSlot query')
    _,e,opened,path,directory,records=packet
    end=approved.anchor.last
    require(type(e) is int and 0<=e<=end.epoch,'unknown OSlot publication')
    ids=sorted({r[0] for r in q}|{e})
    native_views,clock=native.verify_with_clocks(approved.native,ids,opened)
    qs,pins=windows.parameters(kind,approved.native,native_views,q,end.size,end.raw)
    jobs=routes(qs,end.size)
    scope=approved.native[0].scope
    size,raw,_=release(kind,native_views[e])
    if e in (0,end.epoch):
        require(path==[],'unneeded OSlot terminal proof')
        digest=pat.EMPTY if not e else end.digest
    else:
        require(type(path) is list and len(path)==2,'missing OSlot publication')
        digest,proof=path
        view=slot.View(e,size,raw,clock[e],digest)
        verify_inclusion(end.epoch,e-1,slot.issued(scope,view),approved.anchor.catalogue,tuple(proof))
    require(all(h<=size for _,_,h,_ in qs),'position beyond OSlot snapshot')
    names=[int.from_bytes(k,'big') for k in jobs]
    observed=directory_read(digest,names,directory)
    refs={k:([None] if int.from_bytes(k,'big') in observed else []) for k in jobs}
    def close(derived):
        directory_read(digest,names,directory,derived,named=lambda k,r,h:fields.named_head(scope,k,r,h))
    results,work=inferred.read(end.size,refs,jobs,pins,records,bind_roots=close)
    return tuple(results[k.to_bytes(32,'big'),end.size,lo,hi,last] for k,lo,hi,last in qs),work


def cold(kind,trust,image,original,host,notes,requests,context,packet):
    cert,prior,signed=caps.decode(context)
    with TemporaryDirectory() as d:
        path=Path(d)/'slot.receipt';path.write_bytes(cert)
        claim=verified_journal(host,image,path)
    return read(kind,bind(kind,trust,original,prior,claim,signed,notes,requests),requests,packet)
