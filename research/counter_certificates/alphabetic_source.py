"""Serve historical queries from source-authenticated indivisible occurrence groups and original issued roots."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from alphabetic_group_history import History
import binary_historical_control as binary
from checkpoint_buffer import compact_ref
from checkpoint_service import State
from compact_manifest_projection import natural
from ct_balance_log import route
from ct_cold_disclosure import TreeHash, visit
from ct_semantic_index import varint, verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
from monotone_graph import Reader, field
import nested_postings as hist
from packed_digit_runs import require
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
from rank_page_cover import Directory
from rank_source_windows import original_queries
import registered_rows as groups
import shared_issuance_cover as issued
import shared_manifest_source as source
from shared_window_service import checked_requests
from vindex_history import digest


def entry(key,ref):
    return TreeHash.leaf(b"ASentry1"+key.to_bytes(32,"big")+ref.encode())


class Publisher:
    def __init__(self,s):
        self.policy=s.trust.policy
        self.frames=[]
        histories={}
        views=s.views["ordinary"]
        chain=sha256(b"CPCHAIN0").digest()
        for i,(a,b) in enumerate(zip(views,views[1:])):
            header,rows=source.stored_frame(s,i,a.size,b.size,rows=True)
            self.frames.append(pack(">II",header.count,header.groups)+b"".join(header.tiles)+
                               b"".join(k.to_bytes(32,"big")+compact_ref(node.ref) for k,node in rows))
            chain=sha256(b"CPCHAIN1"+chain+header.statement).digest()
            for key,node in rows:
                if key not in histories:
                    histories[key]=History()
                histories[key].add_occurrences(node)
        self.roots={k:h.root() for k,h in histories.items()}
        self.keys=tuple(sorted(histories))
        self.directory=Directory(TreeHash,True)
        for k in self.keys:
            self.directory.append_leaf(entry(k,self.roots[k].ref))
        self.size,self.raw,self.chain=views[-1].size,views[-1].raw,chain
        self.graft_hashes=sum(h.joins+h.publication_joins for h in histories.values())

    def job(self,certified):
        require(1<=len(certified)<=2,"one or two certified native origins required")
        claim=b"ASclaim1"+self.policy+pack(">QI",self.size,len(self.frames))+self.chain+self.raw
        claim+=pack(">Q",len(self.keys))+self.directory.root()+bytes([len(certified)])
        ids=b"".join(image+sha256(journal).digest() for image,journal in certified)
        job=b"ASinput1"+self.policy+bytes([len(certified)])+b"".join(image+field(journal) for image,journal in certified)
        return job+pack(">I",len(self.frames))+b"".join(self.frames),claim+ids

    def opening(self,wanted):
        q=sorted(set(wanted))
        places=set()
        for key in q:
            j=bisect_left(self.keys,key)
            if j<len(self.keys) and self.keys[j]==key:
                places.add(j)
            else:
                if j:
                    places.add(j-1)
                if j<len(self.keys):
                    places.add(j)
        out=bytearray(varint(len(places)))
        ordinal={k:i for i,k in enumerate(q)}
        pos=sorted(places)
        last=-1
        for j in pos:
            k=self.keys[j]
            out.extend(varint(j-last-1))
            last=j
            if k in ordinal:
                out.extend(b"\x00"+varint(ordinal[k]))
            else:
                out.extend(b"\x01"+k.to_bytes(32,"big")+compact_ref(self.roots[k].ref))
        if pos:
            cut=self.directory.at(len(self.keys))
            visit(len(self.keys),[(p,p+1) for p in pos],lambda a,w:out.extend(cut.subroot(a,w)),
                  lambda i:None,lambda a,b:None)
        return bytes(out)


def directory_read(total,root,wanted,proof):
    routes=sorted(set(wanted))
    lookup=set(routes)
    r=Reader(proof)
    count=natural(r)
    require(count<=min(total,len(proof)),"invalid number of alphabetical directory leaves")
    pos,keys,guards=[],[],{}
    p=-1
    for _ in range(count):
        p+=natural(r)+1
        mode=r.number(1)
        if mode==0:
            i=natural(r)
            require(i<len(routes),"unknown requested native key")
            k=routes[i]
        else:
            require(mode==1,"unknown directory leaf")
            k=r.number(32)
            require(k not in lookup,"missing requested occurrence descriptor")
            guards[k]=source._ref(r)
        require(p<total and (not keys or keys[-1]<k),"out-of-order native dictionary proof")
        pos.append(p)
        keys.append(k)
    present=set(keys)&lookup
    for k in routes:
        if k not in present:
            i=bisect_left(keys,k)
            a=pos[i-1] if i else -1
            b=pos[i] if i<len(pos) else total
            require(a+1==b,"unproved ordered-key gap")
    if not total:
        require(root==TreeHash.empty,"different empty source directory")
    def bind(actual):
        if pos:
            def leaf(i):
                k=keys[bisect_left(pos,i)]
                ref=actual[k.to_bytes(32,"big")][0] if k in present else guards[k]
                return entry(k,ref)
            got=visit(total,[(i,i+1) for i in pos],lambda a,w:r.take(32),leaf,TreeHash.join)
            require(got==root,"different certified alphabetic directory")
        r.done()
    return present,bind


@dataclass(frozen=True)
class Verified:
    native:object
    size:int
    raw:bytes
    count:int
    directory:bytes


def join_claims(kind,trust,prior_image,prior,claim,signed,notes):
    """Called on a journal checked with the locally approved outer image."""
    r=Reader(claim)
    require(r.take(8)==b"ASclaim1" and r.take(32)==trust.policy,"different source projection or policy")
    size,epochs,chain,raw,count,root=r.number(8),r.number(4),r.take(32),r.take(32),r.number(8),r.take(32)
    nclaims=r.number(1)
    require(1<=nclaims<=2,"invalid prior image list")
    auth=[(r.take(32),r.take(32)) for _ in range(nclaims)]
    r.done()
    require((bytes.fromhex(prior_image),sha256(prior).digest()) in auth,"different native issuance receipt")
    p=trust.rules()
    r=Reader(prior)
    require(kind in ("ordinary","grouped") and trust.parts[2]==2 and
            r.take(8)==(b"BIclaim1" if kind=="ordinary" else b"BGclaim2") and r.take(2)==bytes((2,p.bits))
            and r.take(32)==p.scope and r.take(32)==trust.raw_image,"wrong original source or issuance grammar")
    if kind=="ordinary":
        old,end=binary.Endpoint.parse(r),binary.Endpoint.parse(r)
        require(old==binary.genesis(p) and (end.state.size,end.state.raw,end.vm)==(size,raw,chain),
                "disconnected original BI history")
    else:
        old,end=groups.State.parse(r),groups.State.parse(r)
        require(old==groups.genesis(p) and (end.cut.size,end.cut.raw,end.cut.continuation)==(size,raw,chain),
                "disconnected original BG2 history")
    r.done()
    require(0<epochs==end.index<p.stride,"different source calendar")
    signed_n,signed_h=signed_link(trust.origin,signed,SimpleNamespace(size=size,raw=raw),notes)
    native=(p,end,signed_n,signed_h) if kind=="ordinary" else groups.VerifiedGroupSource(p,end,signed_n,signed_h)
    return Verified(native,size,raw,count,root)


def _known_mapping(requests,epoch):
    values={q[7] for q in requests if q[0]==epoch}
    require(len(values)<=1 and all(map(digest,values)),"conflicting held terminal mappings")
    return next(iter(values),None)


def compact_claim(kind,native,requests):
    state=native[1]
    known=_known_mapping(requests,state.index)
    mapping=state.state.mapping if kind=="ordinary" else state.root
    require(known is None or known==mapping,"changed held end of the native history")
    body=b"ASold001"+(mapping if known is None else b"")+state.history
    if kind=="grouped":
        c=state.cut
        body+=varint(c.events)+varint(c.rows)+c.journal+c.tape
    return body


def expand_claim(kind,trust,requests,compact,claim):
    require(kind in ("ordinary","grouped"),"unknown original source format")
    r=Reader(claim)
    require(r.take(8)==b"ASclaim1" and r.take(32)==trust.policy,"wrong alphabetic source")
    size,epoch,chain,raw=r.number(8),r.number(4),r.take(32),r.take(32)
    p=trust.rules()
    b=Reader(compact)
    require(b.take(8)==b"ASold001","incorrect compact native issuance")
    root=_known_mapping(requests,epoch)
    if root is None:
        root=b.take(32)
    history=b.take(32)
    if kind=="ordinary":
        tag,old=b"BIclaim1",binary.genesis(p)
        end=binary.Endpoint(epoch,State(size,raw,root),chain,history)
    else:
        tag,old=b"BGclaim2",groups.genesis(p)
        cut=groups.Cut(size,natural(b),natural(b),raw,chain,b.take(32),b.take(32))
        end=groups.State(epoch,root,cut,history)
    b.done()
    return tag+bytes((2,p.bits))+p.scope+trust.raw_image+old.wire()+end.wire()


def build(s,archive,kind,requests,tariff=joint.Tariff()):
    q,pins=original_queries(requests,archive.size,archive.raw)
    keys=[int.from_bytes(k,"big") for k in q]
    forests={k:([archive.roots[int.from_bytes(k,"big")]] if int.from_bytes(k,"big") in archive.roots else []) for k in q}
    wanted={k:joint.batch_positions(forests[k],windows) for k,windows in q.items()}
    body,price=inferred.encode(s.tree.at(archive.size),forests,q,wanted,pins,s.raw,tariff,derive_roots=True,bulk=True)
    return [b"ASquery1",s.catalogues[kind].prove(sorted({r[0] for r in requests})),archive.opening(keys),body],price


def read(kind,verified,requests,packet):
    require(type(packet) is list and len(packet)==4 and packet[0]==b"ASquery1","invalid alphabetic historical query")
    _,certificate,directory,proof=packet
    views=issued.verify(verified.native,sorted({r[0] for r in requests}),certificate)
    checked_requests(kind,requests,verified.native,views)
    qs,pins=original_queries(requests,verified.size,verified.raw)
    present,bind=directory_read(verified.count,verified.directory,(int.from_bytes(k,"big") for k in qs),directory)
    roots={k:([None] if int.from_bytes(k,"big") in present else []) for k in qs}
    answers,stats=inferred.read(verified.size,roots,qs,pins,proof,bind_roots=bind)
    return tuple(answers[route(k).to_bytes(32,"big"),n,lo,hi,last] for _,n,_,k,lo,hi,last,_ in requests),stats


def cold(kind,trust,outer_image,prior_image,host,notes,requests,context,body):
    value=caps.decode(context)
    require(type(value) is list and len(value)==3 and all(type(x) is bytes for x in value[:2]),
            "invalid historical source context")
    proof,prior,signed=value
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"alphabetic.receipt"
        path.write_bytes(proof)
        journal=verified_journal(host,outer_image,path)
    if prior[:8]==b"ASold001":
        prior=expand_claim(kind,trust,requests,prior,journal)
    return read(kind,join_claims(kind,trust,prior_image,prior,journal,signed,notes),requests,body)
