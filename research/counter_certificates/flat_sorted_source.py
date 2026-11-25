"""Bind every native flat B+ checkpoint to all opened groups of an original BI/BG2 source chain."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import binary_historical_control as ordinary
from checkpoint_buffer import compact_ref
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from monotone_graph import Reader,field
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as grouped
from rfc_catalog_query import inclusion_path,verify_inclusion
from shared_manifest_source import stored_frame
from vindex_history import digest,uint


INITIAL=sha256(b"CPCHAIN0").digest()


@dataclass(frozen=True)
class Cut:
    epoch:int
    size:int
    raw:bytes
    chain:bytes
    count:int
    digest:bytes

    def wire(self):
        require(type(self.epoch) is int and 0<=self.epoch<1<<32 and uint(self.size) and uint(self.count)
                and all(digest(v) for v in (self.raw,self.chain,self.digest)),"invalid flat source cut")
        return pack(">IQ",self.epoch,self.size)+self.raw+self.chain+pack(">Q",self.count)+self.digest

    def leaf(self):
        return TreeHash.leaf(b"BHcut001"+self.wire())

    @classmethod
    def parse(cls,r):
        return cls(r.number(4),r.number(8),r.take(32),r.take(32),r.number(8),r.take(32))


GENESIS=Cut(0,0,TreeHash.empty,INITIAL,0,TreeHash.empty)


@dataclass(frozen=True)
class Anchor:
    policy:bytes
    last:Cut
    catalogue:bytes
    certified:tuple

    def wire(self):
        return (b"BHclaim1"+self.policy+self.last.wire()+self.catalogue+bytes([len(self.certified)])
                +b"".join(a+b for a,b in self.certified))

    @classmethod
    def parse(cls,wire):
        r=Reader(wire)
        require(r.take(8)==b"BHclaim1","not a flat sorted source claim")
        policy,last,catalogue=r.take(32),Cut.parse(r),r.take(32)
        count=r.number(1)
        require(1<=count<=2 and last.epoch>0 and last.size>0,"invalid original claim calendar")
        certified=tuple((r.take(32),r.take(32)) for _ in range(count))
        r.done()
        return cls(policy,last,catalogue,certified)


def opened_group(node):
    todo=[node]
    while todo:
        cur=todo.pop()
        if cur.children is None:
            require(cur.ref.count==1 and cur.ref.last==cur.ref.first and digest(cur.value),"bad source occurrence atom")
            yield cur.ref.first,cur.value
        else:
            left,right=cur.children
            todo.extend((right,left))


class Material:
    """The writer's publish(size, triples) provides the independently calculated flat count and digest."""
    def __init__(self,source,writer):
        self.policy=source.trust.policy
        self.frames=[]
        self.cuts=[GENESIS]
        self.catalogue=Directory(TreeHash,True)
        self.records=[]
        self.openings=[]
        views=source.views['ordinary']
        require(views and views[0].size==0,"flat source must start at the true original genesis")
        for epoch,(before,after) in enumerate(zip(views,views[1:]),1):
            head,groups=stored_frame(source,epoch-1,before.size,after.size,rows=True)
            native=bytearray(pack(">II",head.count,head.groups)+b"".join(head.tiles))
            for key,node in groups:
                native.extend(key.to_bytes(32,"big")+compact_ref(node.ref))
            rows=[]
            opening=bytearray()
            for key,node in groups:
                values=tuple(opened_group(node))
                require(len(values)==node.ref.count,"incomplete opening of original group")
                rows.extend((key,p,leaf) for p,leaf in values)
                for p,leaf in values:
                    opening.extend(pack(">Q",p)+leaf)
            self.frames.append(bytes(native))
            self.openings.append(bytes(opening))
            self.records.append(tuple(rows))
            result=writer.publish(after.size,rows)
            chain=sha256(b"CPCHAIN1"+self.cuts[-1].chain+head.statement).digest()
            cut=Cut(epoch,after.size,after.raw,chain,result.count,result.digest)
            self.cuts.append(cut)
            self.catalogue.append_leaf(cut.leaf())
        require(len(self.cuts)>1,"empty flat source publication calendar")

    def job(self,certified):
        require(1<=len(certified)<=2 and all(digest(image) and type(journal) is bytes and journal
                                         for image,journal in certified),"missing original source assumptions")
        bound=tuple((image,sha256(journal).digest()) for image,journal in certified)
        anchor=Anchor(self.policy,self.cuts[-1],self.catalogue.root(),bound)
        frames=b"".join(f+o for f,o in zip(self.frames,self.openings,strict=True))
        wire=(b"BHinput1"+self.policy+bytes([len(certified)])
              +b"".join(image+field(journal) for image,journal in certified)+pack(">I",len(self.frames))+frames)
        return wire,anchor.wire()

    def opening(self,epoch):
        require(type(epoch) is int and 0<=epoch<len(self.cuts),"unknown flat snapshot")
        proof=() if epoch==0 else tuple(inclusion_path(self.catalogue.at(len(self.frames)),epoch-1))
        return self.cuts[epoch].wire(),proof


@dataclass(frozen=True)
class Approved:
    anchor:Anchor
    kind:str
    native:object


def bind(kind,trust,approved_native_image,prior_journal,flat_journal,signed,notes):
    """Use only a flat journal already verified against the independently approved guest image."""
    anchor=Anchor.parse(flat_journal)
    native=bind_authorities(kind,trust,approved_native_image,prior_journal,anchor.policy,anchor.last,
                            anchor.certified,signed,notes)
    return Approved(anchor,kind,native)


def bind_authorities(kind,trust,approved_native_image,prior_journal,source_policy,cut,certified,signed,notes,
                     *, compact_signature=False):
    """Check the original signed endpoint and role against an already verified source statement."""
    policy=trust.rules()
    require(source_policy==trust.policy and trust.parts[2]==2 and policy.initial_vm==INITIAL
            and (bytes.fromhex(approved_native_image),sha256(prior_journal).digest()) in certified,
            "different original flat-source policy or native issuer")
    require(kind in ("ordinary","grouped"),"unsupported original source")
    r=Reader(prior_journal)
    require(r.take(8)==(b"BIclaim1" if kind=="ordinary" else b"BGclaim2")
            and r.take(2)==bytes((2,policy.bits)) and r.take(32)==policy.scope and r.take(32)==trust.raw_image,
            "wrong original native issuer profile")
    if kind=="ordinary":
        old,end=ordinary.Endpoint.parse(r),ordinary.Endpoint.parse(r)
        require(old==ordinary.genesis(policy) and (end.index,end.state.size,end.state.raw,end.vm)==
                (cut.epoch,cut.size,cut.raw,cut.chain),"different original BI source")
    else:
        old,end=grouped.State.parse(r),grouped.State.parse(r)
        require(old==grouped.genesis(policy) and (end.index,end.cut.size,end.cut.raw,end.cut.continuation)==
                (cut.epoch,cut.size,cut.raw,cut.chain),"different original BG2 source")
    r.done()
    require(0<cut.epoch<policy.stride,"invalid native source endpoint")
    if compact_signature:
        from shared_window_genesis_head import read_digest
        n,raw=read_digest(trust.origin,cut.size,cut.raw,signed,notes)
    else:
        n,raw=signed_link(trust.origin,signed,cut,notes)
    native=(policy,end,n,raw) if kind=="ordinary" else grouped.VerifiedGroupSource(policy,end,n,raw)
    return native


def cold(kind,trust,approved_flat_image,receipt,approved_native_image,prior_journal,signed,host,notes):
    checked=verified_journal(host,approved_flat_image,receipt)
    return bind(kind,trust,approved_native_image,prior_journal,checked,signed,notes)


def read_cut(approved,wire,path,native_view=None):
    """Authenticate a historical B+ root and optionally cross-check an already validated native BI/BG2 view."""
    r=Reader(wire)
    cut=Cut.parse(r)
    r.done()
    last=approved.anchor.last
    require(type(path) in (list,tuple) and all(digest(x) for x in path) and cut.epoch<=last.epoch,
            "invalid flat historical proof")
    if cut.epoch:
        verify_inclusion(last.epoch,cut.epoch-1,cut.leaf(),approved.anchor.catalogue,tuple(path))
    else:
        require(cut==GENESIS and not path,"wrong flat genesis")
    if cut.epoch==last.epoch:
        require(cut==last,"different terminal flat head")
    if native_view is not None:
        if approved.kind=="ordinary":
            # Ordinary source views use the native endpoint for the continuation; query views may expose state alone.
            v=native_view
            original=(v.index,v.state.size,v.state.raw,v.vm)
        else:
            v=native_view
            original=(v.index,v.cut.size,v.cut.raw,v.cut.continuation)
        require(original==(cut.epoch,cut.size,cut.raw,cut.chain),"different genuine original cutoff")
    return cut


def _linked_cut(approved,wire,path,issuer_opening):
    cut=read_cut(approved,wire,path)
    if approved.kind=="ordinary":
        i,encoded,vm,opening=issuer_opening
        state=ordinary.at(approved.native,i,encoded,vm,opening)
        original=i,state.size,state.raw,vm
        mapping=state.mapping
    else:
        view=grouped.at(approved.native,*issuer_opening)
        original=view.index,view.cut.size,view.cut.raw,view.cut.continuation
        mapping=view.root
    require(original==(cut.epoch,cut.size,cut.raw,cut.chain),"B+ root is not for the requested original issuance")
    return cut,mapping


def read_native_cut(approved,wire,path,issuer_opening):
    """Verify the original app's historical cutoff and the independently certified source-to-B+ entry together."""
    return _linked_cut(approved,wire,path,issuer_opening)[0]


def read_protected(kind,trust,approved_flat_image,approved_native_image,question,packet,host,notes,read_flat):
    """Verify a detached original application query with its pinned raw head, signed source and B+ proof."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from ct_balance_log import route
    from external_prefix_caps import decode
    from rfc_catalog_query import verify_consistency

    require(type(packet) is list and packet,"invalid flat cold packet")
    tip=packet[0]==b"BHtip001"
    if tip:
        require(len(packet)==6,"invalid flat terminal packet")
        _,receipt,prior,signature,consistency,body=packet
    else:
        require(len(packet)==9 and packet[0]==b"BHcold01","invalid flat historical packet")
        _,receipt,prior,signature,cut_wire,cut_path,native_proof,consistency,body=packet
    require(type(receipt) is bytes and receipt,"missing genuine source receipt")
    if type(signature) is bytes:
        signature=decode(signature)
    with TemporaryDirectory() as tmp:
        filename=Path(tmp)/"flat.receipt"
        filename.write_bytes(receipt)
        approved=cold(kind,trust,approved_flat_image,filename,approved_native_image,prior,signature,host,notes)
    if tip:
        cut=approved.anchor.last
        native_terminal=approved.native[1]
        original_mapping=native_terminal.state.mapping if kind=="ordinary" else native_terminal.root
    else:
        cut,original_mapping=_linked_cut(approved,cut_wire,cut_path,native_proof)
    require(type(question) in (tuple,list) and len(question)==8,"invalid original application query")
    epoch,size,raw,key,lo,hi,last,mapping=question
    require(uint(epoch) and epoch==cut.epoch and uint(size) and digest(raw) and digest(mapping)
            and type(last) is bool and uint(lo) and uint(hi) and lo<=hi<=size<=cut.size,
            "different original flat query bounds")
    require(original_mapping==mapping,"different original application mapping")
    verify_consistency(size,cut.size,raw,cut.raw,tuple(consistency))
    return read_flat(cut,[(route(key),lo,hi,last)],body)[0]
