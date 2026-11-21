"""Original-aligned hash peaks and searchable per-source-block maps in a chronological skew tree."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from itertools import accumulate
from struct import pack,unpack

from checkpoint_buffer import compact_ref
from compact_history_read import exact_ref
from ct_cold_disclosure import TreeHash,visit
import fork_checkpoint as fork
from packed_digit_runs import require
from rank_page_cover import Directory
import rfc_source_batch as rfc
from vindex_history import digest


def h(data):
    return sha256(data).digest()


EMPTY_PEAKS=h(b"CVPEAKS0")


def push_peak(previous,width,value):
    return h(b"CVPEAKS1"+previous+pack(">Q",width)+value)


def original_root(size,stack,peaks):
    require(type(peaks) is tuple and len(peaks)==size.bit_count() and all(map(digest,peaks)),"incomplete raw peaks")
    result=EMPTY_PEAKS
    widths=[1<<j for j in reversed(range(size.bit_length())) if size&(1<<j)]
    for width,v in zip(widths,peaks,strict=True):
        result=push_peak(result,width,v)
    require(result==stack,"different original peak stack")
    return rfc.fold(peaks)


def value_hash(ref):
    return h(b"CVHEAD01"+compact_ref(ref))


def map_leaf(k,v):
    require(type(k) is bytes and len(k)==32 and digest(v),"invalid block map row")
    return TreeHash.leaf(b"CVKEY001"+k+v)


def parent(left_count,left,right_count,right):
    return h(b"CVNODE01"+pack(">Q",left_count)+left+pack(">Q",right_count)+right)


@dataclass(slots=True)
class Node:
    first:int
    stop:int
    value:bytes
    children:tuple|None=None

    @property
    def size(self):
        return self.stop-self.first


def link(a,b):
    require(a.stop==b.first,"disconnected source epochs")
    return Node(a.first,b.stop,parent(a.size,a.value,b.size,b.value),(a,b))


@dataclass(frozen=True,slots=True)
class Record:
    epoch:int
    base:int
    count:int
    keys:int
    chain:bytes
    mapping:bytes

    def wire(self):
        require(0<self.epoch<1<<32 and 0<=self.base and 0<self.count<=1<<20 and self.base+self.count<1<<64
                and 0<=self.keys<1<<32 and digest(self.chain) and digest(self.mapping),"invalid catalogue record")
        return b"CVBLOCK1"+pack(">IQQI",self.epoch,self.base,self.count,self.keys)+self.chain+self.mapping

    @classmethod
    def decode(cls,b):
        require(type(b) is bytes and len(b)==96 and b[:8]==b"CVBLOCK1","invalid source block description")
        r=cls(*unpack(">IQQI",b[8:32]),b[32:64],b[64:])
        r.wire()
        return r


class Map:
    def __init__(self,rows):
        self.rows=sorted(rows,key=lambda pair:pair[0])
        self.keys=[k for k,_ in self.rows]
        require(all(a<b for a,b in zip(self.keys,self.keys[1:])),"repeated full route")
        self.tree=Directory(TreeHash,True)
        self.hashes=[]
        for k,n in self.rows:
            val=value_hash(n.ref)
            self.hashes.append(val)
            self.tree.append_leaf(map_leaf(k.to_bytes(32,"big"),val))

    def node(self,key):
        i=bisect_left(self.keys,key)
        return self.rows[i][1] if i<len(self.keys) and self.keys[i]==key else None

    def open(self,key):
        n=len(self.keys)
        if not n:
            return None
        i=bisect_left(self.keys,key)
        if i<n and self.keys[i]==key:
            first,stop=i,i+1
            body=compact_ref(self.rows[i][1].ref)
        else:
            first,stop=max(0,i-1),min(n,i+1)
            body=[self.keys[j].to_bytes(32,"big")+self.hashes[j] for j in range(first,stop)]
        cut=self.tree.at(n)
        outside=[]
        visit(n,[(first,stop)],lambda a,s:outside.append(cut.subroot(a,s)),lambda _:None,lambda *_:None)
        return [i,body,b"".join(outside)]


def read_map(record,key,proof):
    n=record.keys
    if not n:
        require(proof is None and record.mapping==TreeHash.empty,"invalid empty source map")
        return ()
    require(type(proof) is list and len(proof)==3,"missing source map position")
    i,body,raw=proof
    require(type(i) is int and 0<=i<=n and type(raw) is bytes and len(raw)%32==0,"invalid source map position")
    if type(body) is bytes:
        require(i<n,"member outside map")
        item=exact_ref(body)
        require(record.base<=item.first<=item.last<record.base+record.count,"source entry outside epoch")
        result=(item,)
        first,stop=i,i+1
        leaves=[map_leaf(key.to_bytes(32,"big"),value_hash(item))]
    else:
        first,stop=max(0,i-1),min(n,i+1)
        require(type(body) is list and len(body)==stop-first,"missing source map neighbor")
        result=()
        leaves=[]
        for j,row in enumerate(body,first):
            require(type(row) is bytes and len(row)==64,"bad adjacent key row")
            k=int.from_bytes(row[:32],"big")
            require(k<key if j<i else k>key,"wrong full-key bracket")
            leaves.append(map_leaf(row[:32],row[32:]))
    hidden=iter(raw[j:j+32] for j in range(0,len(raw),32))
    def outside(*_):
        v=next(hidden,None)
        require(v is not None,"missing block map sibling")
        return v
    root=visit(n,[(first,stop)],outside,lambda j:leaves[j-first],TreeHash.join)
    require(root==record.mapping and next(hidden,None) is None,"wrong block map root")
    return result


def read_range(count,root,first,records,proof):
    require(type(count) is int and 0<count<1<<32 and type(first) is int and type(records) in (list,tuple)
            and 0<=first<first+len(records)<=count and type(proof) is bytes and len(proof)%32==0,"invalid catalogue range")
    stop=first+len(records)
    remaining=count
    weights=[]
    while remaining:
        w=(1<<((remaining+1).bit_length()-1))-1
        weights.append(w)
        remaining-=w
    ends=list(accumulate(weights))
    at=0
    def visit_node(base,size,kind,peaks):
        nonlocal at
        if base+size<=first or stop<=base:
            require(at+32<=len(proof),"missing catalogue sibling")
            at+=32
            return proof[at-32:at]
        if size==1:
            record=records[base-first]
            require(record.epoch==base+1,"wrong authenticated epoch index")
            return TreeHash.leaf(record.wire())
        if kind=="bag" and peaks>1:
            left=ends[peaks-2]
            a=visit_node(base,left,"bag",peaks-1)
            b=visit_node(base+left,size-left,"skew",0)
        elif kind=="pair":
            left=size//2
            a=visit_node(base,left,"skew",0)
            b=visit_node(base+left,left,"skew",0)
        else:
            left=size-1
            a=visit_node(base,left,"pair",0)
            b=visit_node(base+left,1,"skew",0)
        return parent(left,a,size-left,b)
    require(visit_node(0,count,"bag",len(weights))==root and at==len(proof),"unbound catalogue range")


class Catalogue:
    def __init__(self,policy):
        self.policy=policy
        self.maps=[]
        self.records=[]
        self.ends=[]
        self.chunks=[]
        self.peaks=[]
        self.chain=fork.EMPTY_CHAIN

    @property
    def size(self):
        return self.ends[-1] if self.ends else 0

    @property
    def root(self):
        return self.chunks[-1][1].value

    def append(self,m,rows):
        require(m.base==self.size and m.policy==self.policy and tuple((k,n.ref) for k,n in rows)==m.rows,
                "different source stream")
        self.chain=fork.append(self.chain,m.statement())
        for w,v in zip(rfc.widths(m.count,rfc.phase(m.base,m.count)),m.roots,strict=True):
            while self.peaks and self.peaks[-1][0]==w:
                v=TreeHash.join(self.peaks.pop()[1],v)
                w*=2
            require(not self.peaks or self.peaks[-1][0]>w,"bad raw append alignment")
            prior=self.peaks[-1][2] if self.peaks else EMPTY_PEAKS
            self.peaks.append((w,v,push_peak(prior,w,v)))
        i=len(self.records)
        mapping=Map(rows)
        rec=Record(i+1,m.base,m.count,len(rows),self.chain,mapping.tree.root())
        current=Node(i,i+1,TreeHash.leaf(rec.wire()))
        if len(self.chunks)>=2 and self.chunks[-1][0].size==self.chunks[-2][0].size:
            right=self.chunks.pop()[0]
            left=self.chunks.pop()[0]
            current=link(link(left,right),current)
        prefix=link(self.chunks[-1][1],current) if self.chunks else current
        self.chunks.append((current,prefix))
        self.records.append(rec)
        self.ends.append(m.base+m.count)
        self.maps.append(mapping)

    def open_range(self,first,stop):
        require(0<=first<stop<=len(self.records),"empty catalogue range")
        outside=[]
        def walk(n):
            if stop<=n.first or n.stop<=first:
                outside.append(n.value)
            elif first<=n.first and n.stop<=stop:
                return
            else:
                for c in n.children: walk(c)
        walk(self.chunks[-1][1])
        return b"".join(outside)

    def journal(self):
        return b"CPCAT001"+self.policy+bytes([11])+pack(">Q",self.size)+self.peaks[-1][2]+self.root+pack(">I",len(self.records))
