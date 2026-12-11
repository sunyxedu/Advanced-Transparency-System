"""Incremental per-key position pages with paid whole-key snapshots and a recursive directory for the residual."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import pack,unpack

import balanced_history as balanced
import block_catalogue as cat
from checkpoint_buffer import compact_ref
import nested_postings as hist
from packed_digit_runs import require
import repeat_directory_wire as repeat
import rfc_source_batch as rfc

TAIL_EMPTY=sha256(b"PVEMPTY1").digest()


def extend_tail(old,pos,leaf):
    h=sha256(b"PVROW001"+(old.root if old else TAIL_EMPTY)+pack(">Q",pos)+leaf).digest()
    require(old is None or old.last<pos,"unordered current original page")
    return hist.Ref(old.first if old else pos,pos,old.count+1 if old else 1,h)


@dataclass(frozen=True,slots=True)
class Header:
    pages:int
    sealed:hist.Ref|None
    tail:hist.Ref|None

    def wire(self):
        body=bytearray(pack(">Q",self.pages))
        for r in (self.sealed,self.tail):
            body.append(int(r is not None))
            if r:body.extend(r.encode())
        return bytes(body)

    @classmethod
    def from_wire(cls,data):
        require(type(data) is bytes and len(data)>=10,"short original page header")
        n=int.from_bytes(data[:8],"big");i=8;parts=[]
        for _ in range(2):
            require(i<len(data) and data[i] in (0,1),"invalid posting section tag")
            present=data[i];i+=1
            if present:
                require(i+56<=len(data),"truncated posting section")
                parts.append(hist.Ref(*unpack(">QQQ",data[i:i+24]),data[i+24:i+56]));i+=56
            else:parts.append(None)
        require(i==len(data),"unused original page header")
        return cls(n,*parts)

    def ref(self,cap):
        require(0<=self.pages<1<<64 and (self.pages==0)==(self.sealed is None)
                and (self.sealed is None or self.sealed.count==self.pages*cap)
                and (self.tail is None or self.tail.count<cap),"wrong posting block extent")
        parts=[r for r in (self.sealed,self.tail) if r is not None]
        require(parts and (len(parts)==1 or parts[0].last<parts[1].first),"unordered page and residual")
        return hist.Ref(parts[0].first,parts[-1].last,sum(r.count for r in parts),
                        sha256(b"PVSLOT01"+pack(">I",cap)+self.wire()).digest())


@dataclass(frozen=True,slots=True)
class Page:
    ref:hist.Ref
    start:int
    children:tuple|None=None


def branch(a,b):
    return Page(hist.join(a.ref,b.ref),a.start,(a,b))


@dataclass(frozen=True,slots=True)
class Frozen:
    header:Header
    ref:hist.Ref
    tree:Page|None
    positions:list


class Slot:
    def __init__(self,key):
        self.key=key
        self.positions=[]
        self.stack=[]
        self.tail=None
        self.pages=0

    def push(self,cap,pos,value):
        require(not self.positions or self.positions[-1]<pos,"out-of-order original slot")
        self.positions.append(pos)
        self.tail=extend_tail(self.tail,pos,value)
        if self.tail.count<cap: return
        self.pages+=1
        chunk=Page(self.tail,len(self.positions)-cap)
        self.tail=None
        weight=1
        if len(self.stack)>=2 and self.stack[-1][0]==self.stack[-2][0]:
            w,b,_=self.stack.pop()
            _,a,_=self.stack.pop()
            chunk=branch(branch(a,b),chunk)
            weight=2*w+1
        prefix=branch(self.stack[-1][2],chunk) if self.stack else chunk
        self.stack.append((weight,chunk,prefix))

    def freeze(self,cap):
        root=self.stack[-1][2] if self.stack else None
        head=Header(self.pages,root.ref if root else None,self.tail)
        return Frozen(head,head.ref(cap),root,self.positions)


def append_raw(peaks,base,count,forest):
    for w,h in zip(rfc.widths(count,rfc.phase(base,count)),forest,strict=True):
        while peaks and peaks[-1][0]==w:
            h=cat.TreeHash.join(peaks.pop()[1],h)
            w*=2
        require(not peaks or peaks[-1][0]>w,"unaligned snapshot original frontier")
        prev=peaks[-1][2] if peaks else cat.EMPTY_PEAKS
        peaks.append((w,h,cat.push_peak(prev,w,h)))


class Archive:
    def __init__(self,policy,cap=16,*,deferred=False):
        require(2<=cap<1<<20,"invalid snapshot page capacity")
        self.policy,self.cap,self.deferred=policy,cap,deferred
        self.pending_events=[]
        self.slots=[];self.by_key={}
        self.peaks=[];self.size=self.epochs=0
        self.base_end=self.pending=self.rebuilds=self.rebuilt_keys=self.delta_heads=0
        self.base=cat.Map(())
        self.delta=balanced.Archive(repeat.profile())

    def update(self,m,source_rows,leaves,stride=None):
        require(m.policy==self.policy and m.base==self.size and tuple((k,n.ref) for k,n in source_rows)==m.rows and
                m.count==len(leaves) and tuple(rfc.build_roots(leaves,rfc.phase(m.base,m.count)))==m.roots,
                "different canonical source positions")
        append_raw(self.peaks,m.base,m.count,m.roots)
        step=stride or m.count
        require(0<step<1<<32,"invalid source partition")
        groups=[[] for _ in range((m.count+step-1)//step)]
        width=((m.count-1).bit_length()+7)//8
        out=bytearray(pack(">I",self.cap))
        if source_rows: out.extend(b"".join(leaves))
        for key,node in source_rows:
            items=hist.read((node.ref,),m.base,m.base+m.count,False,hist.prove((node,),m.base,m.base+m.count,False))
            previous=-1;positions=[]
            for pos,h in items:
                off=pos-m.base
                require(0<=off<m.count and leaves[off]==h,"wrong original leaf in source group")
                out.extend(off.to_bytes(width,"big"))
                group=off//step
                if group!=previous:
                    positions=[];groups[group].append((key,positions))
                positions.append(pos);previous=group
        for j,packet in enumerate(groups):
            increment=sum(len(positions) for _,positions in packet)
            full=self.pending+increment>=max(1,len(self.base.keys))
            incoming=[]
            for k,positions in packet:
                if not self.deferred:
                    slot=self.by_key.get(k)
                    if slot is None:
                        slot=len(self.slots);self.by_key[k]=slot;self.slots.append(Slot(k))
                    out.extend(pack(">I",slot))
                peaks=[]
                for idx,pos in enumerate(positions):
                    h=leaves[pos-m.base]
                    if self.deferred:self.pending_events.append((k,pos,h))
                    else:self.slots[slot].push(self.cap,pos,h)
                    if not full: hist.carry(idx,peaks,hist.Node.single(pos,h),hist.Node.branch)
                if not full:incoming.append((k,hist.fold(peaks,hist.Node.branch)))
            self.pending+=increment
            if full:
                if self.deferred:
                    import stable_prefix_order
                    order=stable_prefix_order.indices([e[0] for e in self.pending_events],256,32)
                    width=((len(order)-1).bit_length()+7)//8
                    slots=[]
                    i=0
                    for j1 in order:
                        out.extend(j1.to_bytes(width,"big"))
                        key,pos,h=self.pending_events[j1]
                        if not slots or slots[-1].key!=key:
                            while i<len(self.slots) and self.slots[i].key<key:
                                slots.append(self.slots[i]);i+=1
                            if i<len(self.slots) and self.slots[i].key==key:
                                slots.append(self.slots[i]);i+=1
                            else:slots.append(Slot(key))
                        slots[-1].push(self.cap,pos,h)
                    slots.extend(self.slots[i:])
                    self.slots=slots
                    self.pending_events=[]
                    entries=[(s.key,s.freeze(self.cap)) for s in slots]
                else:
                    order=sorted(range(len(self.slots)),key=lambda i:self.slots[i].key)
                    for i in order: out.extend(pack(">I",i))
                    entries=[(self.slots[i].key,self.slots[i].freeze(self.cap)) for i in order]
                self.base=cat.Map(entries)
                self.rebuilds+=1;self.rebuilt_keys+=len(entries)
                self.base_end=m.base+min((j+1)*step,m.count)
                self.pending=0
                self.delta=balanced.Archive(repeat.profile())
            elif incoming:
                self.delta_heads+=len(incoming)
                repeat.step(out,self.delta.p,self.delta.add(incoming))
        self.size+=m.count;self.epochs+=1
        return bytes(out)

    def journal(self):
        return (b"CPSLOT01"+self.policy+bytes([13 if self.deferred else 12])+pack(">Q",self.size)+self.peaks[-1][2]+
                pack(">IQII",self.epochs,self.base_end,len(self.base.keys),self.cap)+self.base.tree.root()+self.delta.root)


@dataclass(frozen=True,slots=True)
class Head:
    size:int
    raw:bytes
    epoch:int
    base_end:int
    keys:int
    cap:int
    base_root:bytes
    delta_root:bytes


def joined(source,view,policy,peaks,mode=12):
    require(type(source) is bytes and len(source)==84 and source[:40]==b"CPCARRY1"+policy and
            type(view) is bytes and view[:92]==b"CPVIEW01"+source,"different snapshot source")
    b=view[92:]
    require(len(b)==165 and mode in (12,13) and b[:41]==b"CPSLOT01"+policy+bytes([mode]) and b[41:49]==source[40:48] and
            b[81:85]==source[48:52],"wrong snapshot identity")
    size=int.from_bytes(b[41:49],"big")
    epoch,base,d,cap=unpack(">IQII",b[81:101])
    require(0<epoch<=size and base<=size and (base==0)==(d==0) and 2<=cap<1<<20,"invalid base extent")
    return Head(size,cat.original_root(size,b[49:81],peaks),epoch,base,d,cap,b[101:133],b[133:165])


def certified(host,source_id,view_id,source_receipt,view_receipt,policy,peaks,mode=12):
    from ct_semantic_index import verified_journal
    return joined(verified_journal(host,source_id,source_receipt),verified_journal(host,view_id,view_receipt),policy,peaks,mode)


def _overlap(ref,lo,hi):
    return ref is not None and lo<hi and lo<=ref.last and ref.first<hi


def _walk(tree,lo,hi,cap,ref,split,page):
    stack=[tree] if tree is not None else []
    while stack:
        t=stack.pop()
        h=ref(t)
        if not _overlap(h,lo,hi):continue
        if h.count==cap:
            page(t)
        else:
            children=split(t)
            stack.extend(reversed(children))


def open_static(p,k,lo,hi,raw_hash,record):
    import ordered_positions as ordinal
    key=p.base.node(k)
    mapproof=p.base.open(k)
    if key is None: return [mapproof]
    path=[];payload=[]
    def piece(start,h):
        positions=key.positions[start:start+h.count]
        outside=[]
        for i in positions:
            if lo<=i<hi:payload.append(record(i))
            else:outside.append(raw_hash(i))
        path.append([ordinal.encode(h.first,h.last+1,positions),b"".join(outside)])
    def split(t):
        l,r=t.children
        path.append(compact_ref(l.ref)+compact_ref(r.ref))
        return l,r
    _walk(key.tree,lo,hi,p.cap,lambda t:t.ref,split,lambda t:piece(t.start,t.ref))
    if _overlap(key.header.tail,lo,hi):piece(key.header.pages*p.cap,key.header.tail)
    return [mapproof,key.header.wire(),path,payload]


def read_static(head,q,lo,hi,wire):
    from io import BytesIO
    from types import SimpleNamespace
    from compact_history_read import ref as read_ref
    from ct_cold_disclosure import TreeHash
    import ordered_positions as ordinal
    require(type(wire) is list and len(wire) in (1,4),"invalid static lookup")
    refs=cat.read_map(SimpleNamespace(keys=head.keys,mapping=head.base_root,base=0,count=head.base_end),q,wire[0])
    if not refs:
        require(len(wire)==1,"unused static history")
        return ()
    require(len(wire)==4 and type(wire[2]) is list and type(wire[3]) is list,"missing static history")
    h=Header.from_wire(wire[1])
    require(h.ref(head.cap)==refs[0],"incorrect per-key page head")
    path=iter(wire[2]);raw=iter(wire[3]);result=[]
    def piece(ref):
        item=next(path,None)
        require(type(item) is list and len(item)==2 and type(item[1]) is bytes,"missing original position page")
        ps=ordinal.decode(ref.first,ref.last+1,ref.count,item[0])
        hidden=BytesIO(item[1])
        known=None
        for pos in ps:
            if lo<=pos<hi:
                value=next(raw,None)
                require(type(value) is bytes,"missing original row")
                digest=TreeHash.leaf(value)
                result.append((pos,value))
            else:
                digest=hidden.read(32)
                require(len(digest)==32,"missing original leaf hash")
            known=extend_tail(known,pos,digest)
        require(known==ref and not hidden.read(1),"wrong original page hash")
    def split(ref):
        data=next(path,None)
        require(type(data) is bytes,"missing ordered page fork")
        s=BytesIO(data)
        l,r=read_ref(s),read_ref(s)
        require(l.count%head.cap==r.count%head.cap==0 and hist.join(l,r)==ref and not s.read(1),"unbound page fork")
        return l,r
    _walk(h.sealed,lo,hi,head.cap,lambda x:x,split,piece)
    if _overlap(h.tail,lo,hi):piece(h.tail)
    stop=object()
    require(next(path,stop) is stop and next(raw,stop) is stop,"unused static proof data")
    return tuple(result)


def delta_service(p,tree,records):
    import checkpoint_service as service
    result=service.Archive(9,p.policy,raw_view=(tree,records),start=p.base_end)
    result.p,result.index=p.delta.p,p.delta
    result.state=service.State(p.size,tree.at(p.size).root,p.delta.root)
    return result


def encode(p,delta,pin,key,lo,hi,latest,raw_hash):
    import cbor2
    import compact_checkpoint_query as cold
    from ct_balance_log import route
    from rfc_catalog_query import consistency_path
    from vindex_history import window
    window(0,pin,lo,hi,latest)
    require(pin<=p.size,"uncertified original query")
    q=route(key)
    claimed=None
    if latest and max(p.base_end,lo)<hi:
        evidence=delta.evidence(p.size,key,max(p.base_end,lo),hi,True)
        ans=balanced.read(delta.p,p.delta.root,q,max(p.base_end,lo),hi,True,evidence.index)
        if ans:claimed=ans[0][0]
    if latest and claimed is None and lo<min(p.base_end,hi):
        stable=p.base.node(q)
        if stable is not None:
            j=bisect_left(stable.positions,hi,0,stable.ref.count)-1
            if j>=0 and lo<=stable.positions[j]:claimed=stable.positions[j]
    first=lo if claimed is None else claimed
    mid=p.base_end
    old=open_static(p,q,first,min(hi,mid),raw_hash,delta.records.__getitem__) if first<min(hi,mid) else None
    suffix=cold.encode(delta,p.size,key,max(mid,first),hi,False) if max(mid,first)<hi else None
    bridge=b"".join(consistency_path(delta.tree.at(p.size),pin))
    return cbor2.dumps([b"PVQUERY1",bridge,claimed,old,suffix],canonical=True)


def read(delta_profile,head,pin,original,key,lo,hi,latest,packet):
    import cbor2
    from io import BytesIO
    import compact_checkpoint_query as cold
    from checkpoint_service import State
    from ct_balance_log import route
    from ct_semantic_index import key_bytes
    from rfc_catalog_query import verify_consistency
    from vindex_history import window
    window(0,pin,lo,hi,latest)
    require(key_bytes(key) and type(packet) is bytes and pin<=head.size,"invalid original snapshot question")
    s=BytesIO(packet);v=cbor2.load(s)
    require(not s.read(1) and type(v) is list and len(v)==5 and v[0]==b"PVQUERY1","unknown snapshot response")
    _,path,claim,old,recent=v
    verify_consistency(pin,head.size,original,head.raw,cold.digests(path))
    require(claim is None or latest and type(claim) is int and lo<=claim<hi,"wrong latest original position")
    start=lo if claim is None else claim
    if start<min(head.base_end,hi): left=read_static(head,route(key),start,min(head.base_end,hi),old)
    else:
        require(old is None,"unused static snapshot path")
        left=()
    if max(head.base_end,start)<hi:
        state=State(head.size,head.raw,head.delta_root)
        right=cold.read(delta_profile,9,state,head.size,head.raw,key,max(head.base_end,start),hi,False,recent)
    else:
        require(recent is None,"unused delta query")
        right=()
    result=left+right
    if latest:
        require((not result if claim is None else len(result)==1 and result[0][0]==claim),"incomplete latest snapshot response")
    return result
