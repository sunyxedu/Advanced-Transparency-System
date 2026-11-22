"""Certify persistent source and catalogue peaks; postpone RFC folds to readers of actual cutoffs."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack
from types import SimpleNamespace

from checkpoint_manifest import Header
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
import rank_source_windows as windows
from rfc_catalog_query import inclusion_path,verify_inclusion
from rfc_source_batch import aligned_widths
from shared_manifest_source import Carry
from source_head_capsule import State,prove_records,read_records
from vindex_history import digest,uint


def empty(domain):
    return sha256(b"SPempty1"+bytes([domain])).digest()


GENESIS=State(0,0,sha256(b"CPCHAIN0").digest(),empty(0),empty(1))


@dataclass(frozen=True,slots=True)
class Peak:
    height:int
    value:bytes
    tail:object
    seal:bytes


def seal(domain,stack):
    return empty(domain) if stack is None else stack.seal


def node(domain,h,value,tail):
    return sha256(b"SPnode01"+bytes((domain,h))+value+tail).digest()


class Frontier:
    def __init__(self,domain,top=None):
        self.domain,self.top,self.local=domain,top,0
        self.pops=self.outside=0

    def add(self,size,height,value,packet=None):
        while size >> height & 1:
            top=self.top
            require(top is not None and top.height==height,"missing expected original peak")
            self.pops+=1
            if self.local:
                self.local-=1
            else:
                self.outside+=1
                if packet is not None:
                    packet.extend(top.value+seal(self.domain,top.tail))
            value=TreeHash.join(top.value,value)
            self.top=top.tail
            height+=1
        require(self.top is None or self.top.height>height,"incorrect source frontier order")
        new=node(self.domain,height,value,seal(self.domain,self.top))
        self.top=Peak(height,value,self.top,new)
        self.local+=1


def emit_peaks(top):
    data=bytearray()
    while top is not None:
        data.extend(top.value)
        top=top.tail
    return bytes(data)


def open_peaks(domain,n,expected,proof):
    require(uint(n) and digest(expected) and type(proof) is bytes and len(proof)==32*n.bit_count(),
            "wrong source peak material")
    r=Reader(proof)
    peaks=[(h,r.take(32)) for h in range(n.bit_length()) if n>>h&1]
    tail=empty(domain)
    for h,value in reversed(peaks):
        tail=node(domain,h,value,tail)
    require(tail==expected,"incorrect certified source stack")
    root=None
    for _,value in peaks:
        root=value if root is None else TreeHash.join(value,root)
    return TreeHash.empty if root is None else root


def record(i,n,raw,chain):
    return TreeHash.leaf(b"SPview01"+pack(">IQ",i,n)+raw+chain)


def advance(s,raw,cat,header,packet=None):
    require(header.base==s.size,"disconnected original frame")
    end=s.size+header.count
    if packet is not None:
        packet.extend(pack(">II",header.count,header.groups)+header.names)
    pos=s.size
    for width,value in zip(aligned_widths(pos,end),header.tiles,strict=True):
        if packet is not None:
            packet.extend(value)
        raw.add(pos,width.bit_length()-1,value,packet)
        pos+=width
    chain=sha256(b"CPCHAIN1"+s.chain+header.statement).digest()
    raw_head=seal(0,raw.top)
    leaf=record(s.epoch+1,end,raw_head,chain)
    cat.add(s.epoch,0,leaf,packet)
    return State(s.epoch+1,end,chain,raw_head,seal(1,cat.top)),leaf


class Publisher:
    def __init__(self,trust,headers):
        self.trust,self.headers=trust,tuple(headers)
        self.states=[GENESIS]
        self.snapshots=[(None,None)]
        self.catalogue=Directory(TreeHash,True)
        raw,cat=Frontier(0),Frontier(1)
        for hdr in self.headers:
            require(hdr.statement[8:40]==trust.policy,"different original mapper")
            s,leaf=advance(self.states[-1],raw,cat,hdr)
            self.catalogue.append_leaf(leaf)
            self.states.append(s)
            self.snapshots.append((raw.top,cat.top))

    def job(self,a,b):
        require(0<=a<b<len(self.states),"invalid checked source span")
        start=self.states[a]
        raw,cat=(Frontier(i,top) for i,top in enumerate(self.snapshots[a]))
        p=self.trust
        data=bytearray(b"SPinput1"+p.raw_image+p.policy+start.wire()+pack(">I",b-a))
        state=start
        for header in self.headers[a:b]:
            state,_=advance(state,raw,cat,header,data)
        require(state==self.states[b],"different chronological source endpoint")
        return bytes(data),b"SPclaim1"+p.raw_image+p.policy+start.wire()+state.wire(),dict(
            tiles=sum(len(h.tiles) for h in self.headers[a:b]),raw_pops=raw.pops,history_pops=cat.pops,
            outside_pops=raw.outside+cat.outside)

    def ending(self,index=None):
        i=len(self.states)-1 if index is None else index
        return tuple(emit_peaks(top) for top in self.snapshots[i])

    def many(self,indices):
        return prove_records(self.states,self.catalogue,indices)

    def at(self,index,stop=None):
        stop=len(self.states)-1 if stop is None else stop
        require(0<=index<=stop<len(self.states),"unknown actual source release")
        if index in (0,stop):
            return b""
        s=self.states[index]
        return pack(">Q",s.size)+s.chain+s.raw+emit_peaks(self.snapshots[index][0])+b"".join(
            inclusion_path(self.catalogue.at(stop),index-1))


@dataclass(frozen=True)
class Verified:
    trust:object
    state:State
    raw:bytes
    catalogue:bytes
    signed_size:int
    signed_root:bytes


def verify(trust,image,receipts,host,ending,signed,notes):
    require(receipts and trust.parts[2]==2 and len(ending)==2,"missing original source capsule")
    old=GENESIS
    for file in receipts:
        r=Reader(verified_journal(host,image,file))
        require(r.take(8)==b"SPclaim1" and r.take(32)==trust.raw_image and r.take(32)==trust.policy and
                State.parse(r)==old,"wrong or disconnected source capsule")
        new=State.parse(r)
        r.done()
        require(old.epoch<new.epoch<trust.rules().stride and old.size<new.size,"invalid source transition")
        old=new
    raw=open_peaks(0,old.size,old.raw,ending[0])
    catalogue=open_peaks(1,old.epoch,old.history,ending[1])
    n,root=signed_link(trust.origin,signed,SimpleNamespace(size=old.size,raw=raw),notes)
    return Verified(trust,old,raw,catalogue,n,root)


def at(source,i,proof):
    last=source.state
    require(type(source) is Verified and uint(i) and i<=last.epoch and type(proof) is bytes,
            "unissued raw source cutoff")
    if i in (0,last.epoch):
        require(not proof,"extra endpoint peaks")
        return (0,TreeHash.empty,GENESIS.chain) if not i else (last.size,source.raw,last.chain)
    r=Reader(proof)
    n,chain,stack=r.number(8),r.take(32),r.take(32)
    require(i<=n<last.size,"invalid old source length")
    raw=open_peaks(0,n,stack,r.take(32*n.bit_count()))
    require((len(proof)-r.at)%32==0,"invalid original catalogue opening")
    path=tuple(r.take(32) for _ in range((len(proof)-r.at)//32))
    verify_inclusion(last.epoch,i-1,record(i,n,stack,chain),source.catalogue,path)
    return n,raw,chain


def many(source,indices,proof):
    return read_records(source.state,source.catalogue,indices,proof,GENESIS,record)


def read(kind,source,requests,proof,body):
    i=max((r[0] for r in requests),default=0)
    n,raw,chain=at(source,i,proof)
    def origin(size,root):
        require(size==n and root==raw,"different decoded historical original root")
        return source.signed_size,source.signed_root
    return windows._read(kind,Carry(source.trust,n,i,chain),requests,body,origin)
