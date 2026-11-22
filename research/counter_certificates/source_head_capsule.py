"""Prove source-only cutoffs and read exact previous native directories at one authenticated prefix."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
import rank_source_windows as windows
from rfc_catalog_query import inclusion_path, verify_inclusion
from rfc_source_batch import aligned_widths
from shared_manifest_source import Carry
from vindex_history import digest, uint


@dataclass(frozen=True)
class State:
    epoch:int
    size:int
    chain:bytes
    raw:bytes
    history:bytes

    def wire(self):
        return pack(">IQ",self.epoch,self.size)+self.chain+self.raw+self.history

    @classmethod
    def parse(cls,r):
        return cls(r.number(4),r.number(8),r.take(32),r.take(32),r.take(32))


GENESIS=State(0,0,sha256(b"CPCHAIN0").digest(),TreeHash.empty,TreeHash.empty)


def record(i,n,raw,chain):
    return TreeHash.leaf(b"SHview01"+pack(">IQ",i,n)+raw+chain)


@dataclass(frozen=True,slots=True)
class Header:
    base:int
    count:int
    groups:int
    names:bytes
    tiles:tuple
    statement:bytes

    @classmethod
    def original(cls,policy,statement,tiles):
        require(type(statement) is bytes and len(statement)==124 and statement[:8]==b"CPSRC001" and
                statement[8:40]==policy,"wrong original frame or policy")
        base=int.from_bytes(statement[40:48],"big")
        count=int.from_bytes(statement[48:56],"big")
        groups=int.from_bytes(statement[56:60],"big")
        require(0<count<=1<<20 and len(tiles)==len(aligned_widths(base,base+count)) and all(map(digest,tiles))
                and sha256(b"CPRAWS01"+pack(">I",len(tiles))+b"".join(tiles)).digest()==statement[60:92],
                "different native tile list")
        return cls(base,count,groups,statement[92:],tuple(tiles),statement)


class Publisher:
    def __init__(self,trust,tree,frames):
        self.trust,self.tree=trust,tree
        self.frames=tuple(m if type(m) is Header else Header.original(trust.policy,m.statement(),m.roots) for m in frames)
        self.catalogue=Directory(TreeHash,True)
        self.states=[GENESIS]
        for i,m in enumerate(self.frames,1):
            old=self.states[-1]
            require(m.base==old.size and m.statement[8:40]==trust.policy,"different raw source ABI")
            chain=sha256(b"CPCHAIN1"+old.chain+m.statement).digest()
            n=m.base+m.count
            raw=tree.at(n).root
            self.catalogue.append_leaf(record(i,n,raw,chain))
            self.states.append(State(i,n,chain,raw,self.catalogue.root()))

    def job(self,a,b):
        require(0<=a<b<len(self.states),"invalid capsule interval")
        start,end=self.states[a],self.states[b]
        parts=[b"SHinput1",self.trust.raw_image,self.trust.policy,start.wire()]
        for store,size in ((self.tree,start.size),(self.catalogue,start.epoch)):
            cut=store.at(size)
            pos=0
            for width in aligned_widths(0,size):
                parts.append(cut.subroot(pos,width))
                pos+=width
        parts.append(pack(">I",b-a))
        for m in self.frames[a:b]:
            parts.extend((pack(">II",m.count,m.groups),m.names,*m.tiles))
        return b"".join(parts),b"SHclaim1"+self.trust.raw_image+self.trust.policy+start.wire()+end.wire()

    def proof(self,index,stop=None):
        stop=len(self.states)-1 if stop is None else stop
        require(0<=index<=stop<len(self.states),"unissued source view")
        if index in (0,stop):
            return b""
        s=self.states[index]
        return pack(">Q",s.size)+s.raw+s.chain+b"".join(inclusion_path(self.catalogue.at(stop),index-1))

    def many(self,indices):
        return prove_records(self.states,self.catalogue,indices)


def prove_records(states,catalogue,indices):
    last=states[-1]
    chosen=tuple(sorted(set(indices)-{0,last.epoch}))
    require(all(uint(i) and 0<i<last.epoch for i in chosen),"unissued source cut")
    out=bytearray()
    for i in chosen:
        s=states[i]
        out.extend(pack(">Q",s.size)+s.raw+s.chain)
    if chosen:
        cut=catalogue.at(last.epoch)
        def outside(a,w):
            if (a,w)!=(last.epoch-1,1):
                out.extend(cut.subroot(a,w))
        visit(last.epoch,[(i-1,i) for i in chosen],outside,lambda _:None,lambda _a,_b:None)
    return bytes(out)


@dataclass(frozen=True)
class Verified:
    trust:object
    state:State
    signed_size:int
    signed_root:bytes


def verify(trust,image,receipts,host,signed,notes):
    state=GENESIS
    require(receipts and trust.parts[2]==2,"missing capsule or incompatible source mode")
    for path in receipts:
        r=Reader(verified_journal(host,image,path))
        require(r.take(8)==b"SHclaim1" and r.take(32)==trust.raw_image and r.take(32)==trust.policy,
                "different checkpoint source program or policy")
        old,new=State.parse(r),State.parse(r)
        r.done()
        require(old==state and state.epoch<new.epoch<trust.rules().stride and state.size<new.size,
                "disconnected source-checkpoint certificates")
        state=new
    n,raw=signed_link(trust.origin,signed,SimpleNamespace(size=state.size,raw=state.raw),notes)
    return Verified(trust,state,n,raw)


def at(source,index,proof):
    last=source.state
    require(uint(index) and index<=last.epoch and type(proof) is bytes,"unissued source checkpoint")
    if index in (0,last.epoch):
        require(not proof,"extra source endpoint proof")
        s=GENESIS if not index else last
        return s.size,s.raw,s.chain
    r=Reader(proof)
    n,raw,chain=r.number(8),r.take(32),r.take(32)
    require(index<=n<last.size and (len(proof)-r.at)%32==0,"impossible source cutoff")
    path=tuple(r.take(32) for _ in range((len(proof)-r.at)//32))
    verify_inclusion(last.epoch,index-1,record(index,n,raw,chain),last.history,path)
    return n,raw,chain


def many(source,indices,proof):
    return read_records(source.state,source.state.history,indices,proof,GENESIS,record)


def read_records(last,expected,indices,proof,genesis,leaf):
    indices=tuple(indices)
    require(all(uint(i) and i<=last.epoch for i in indices),"unissued source checkpoints")
    result={}
    if 0 in indices:
        result[0]=0,genesis.raw,genesis.chain
    if last.epoch in indices:
        result[last.epoch]=last.size,last.raw,last.chain
    chosen=sorted(set(indices)-{0,last.epoch})
    r=Reader(proof)
    leaves={}
    for i in chosen:
        n,raw,chain=r.number(8),r.take(32),r.take(32)
        require(i<=n<last.size,"impossible original source release")
        result[i]=n,raw,chain
        leaves[i-1]=leaf(i,n,raw,chain)
    if leaves:
        def outside(a,w):
            return leaf(last.epoch,last.size,last.raw,last.chain) if (a,w)==(last.epoch-1,1) else r.take(32)
        actual=visit(last.epoch,[(i-1,i) for i in chosen],outside,leaves.__getitem__,TreeHash.join)
        require(actual==expected,"unbound source checkpoint set")
    r.done()
    return result


def build(data,publisher,requests,tariff):
    last=max((q[0] for q in requests),default=0)
    body,stats=windows.build(data,requests,tariff,cover_index=last)
    return [b"SHquery1",publisher.proof(last),body],stats


def read(kind,source,requests,packet):
    require(type(source) is Verified and type(packet) is list and len(packet)==3 and packet[0]==b"SHquery1",
            "invalid source-capsule session")
    last=max((q[0] for q in requests),default=0)
    size,raw,chain=at(source,last,packet[1])
    def raw_link(n,root):
        require(n==size and root==raw,"wrong original raw root at source cutoff")
        return source.signed_size,source.signed_root
    return windows._read(kind,Carry(source.trust,size,last,chain),requests,packet[2],raw_link)


def cold(kind,trust,image,host,notes,requests,wire):
    values=caps.decode(wire)
    require(type(values) is list and len(values)==4 and values[0]==b"SHcold01"
            and type(values[1]) is list and all(type(b) is bytes for b in values[1]),"invalid cold source packet")
    with TemporaryDirectory() as d:
        files=[]
        for i,blob in enumerate(values[1]):
            path=Path(d)/str(i)
            path.write_bytes(blob)
            files.append(path)
        source=verify(trust,image,files,host,values[2],notes)
    return read(kind,source,requests,values[3])
