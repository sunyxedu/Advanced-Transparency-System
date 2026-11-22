"""Recover published sorted PMA positions from immutable insertion prefixes and short scatter records."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256

import zstandard
from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from historical_occurrence_ranks import RankLevel
from local_height_range_tree import geometry
from monotone_graph import Reader
from packed_digit_runs import require
from pascal_packed_archive import PackedArchive,SlotTree,_parent
from snapshot_hash_archive import Head,occurrence,validate
from weighted_group_dictionary import branch


@dataclass(frozen=True,slots=True)
class Scatter:
    at:int
    rank:int
    count:int


class Order:
    """Map a sorted rank in any insertion prefix to the immutable final tuple number."""
    def __init__(self,arrivals):
        self.keys=sorted(arrivals)
        require(all(x<y for x,y in zip(self.keys,self.keys[1:])),'repeated source tuple')
        ids={key:i for i,key in enumerate(self.keys)}
        ranks=[ids[key] for key in arrivals]
        self.levels=[]
        for bit in reversed(range(max(0,len(ranks)-1).bit_length())):
            level=RankLevel(ranks,bit)
            ranks=level.next
            del level.next
            self.levels.append(level)

    def select(self,limit,k):
        require(0<=k<limit<=len(self.keys),'rank outside insertion prefix')
        lo,hi,value=0,limit,0
        for level in self.levels:
            left=level.ones(lo);right=level.ones(hi)
            zeros=hi-lo-right+left
            value*=2
            if k<zeros:
                lo,hi=lo-left,hi-right
            else:
                k-=zeros;value+=1
                lo,hi=level.zero+left,level.zero+right
        return value

    def rank(self,limit,key):
        number=bisect_left(self.keys,key)
        if number==len(self.keys):
            return limit
        lo,hi,count=0,limit,0
        for bit,level in zip(reversed(range(len(self.levels))),self.levels,strict=True):
            left=level.ones(lo);right=level.ones(hi)
            if (number>>bit)&1:
                count+=hi-lo-(right-left)
                lo,hi=level.zero+left,level.zero+right
            else:
                lo,hi=lo-left,hi-right
        return count


class Writer(PackedArchive):
    """Keep one description of each actual move, and optional per-physical-subtree digest versions."""
    def __init__(self,cutoff=24,depths=(),*,keep_native=True):
        self.cutoff=cutoff
        self.keep_native=keep_native
        self.depths=frozenset(depths)
        self.arrivals=[]
        self.events={}
        self.saved={}
        self.capacities=[16]
        self.pending=[]
        super().__init__()

    def _slot_geometry(self,capacity):
        root,_,_=geometry(capacity,lambda i:SlotTree(i,i+1),_parent,self.cutoff)
        return root

    def _insert(self,value,dirty,stat):
        super()._insert(value,dirty,stat)
        lo,hi=dirty[-1]
        width=hi-lo
        # Directory ancestors give the number of live entries before this aligned rewrite.
        p=(self.blocks+lo//self.width)//(width//self.width)
        count=self.counts[p]
        rank=0
        while p>1:
            if p&1:
                rank+=self.counts[p-1]
            p//=2
        self.arrivals.append(value.first)
        key=self.capacity,lo,width
        self.pending.append((key,Scatter(len(self.arrivals),rank,count)))

    def _refresh(self,dirty,stat):
        super()._refresh(dirty,stat)
        if not self.depths or not dirty:
            return
        spans=[]
        for lo,hi in sorted(dirty):
            if spans and lo<=spans[-1][1]:
                spans[-1][1]=max(hi,spans[-1][1])
            else:
                spans.append([lo,hi])
        starts=[v[0] for v in spans]
        date=len(self.heads)
        max_depth=max(self.depths)
        def visit(v,depth):
            pos=bisect_left(starts,v.stop)-1
            if pos<0 or spans[pos][1]<=v.first or v.left is None:
                return
            if depth in self.depths:
                key=self.capacity,v.first,v.stop-v.first
                log=self.saved.setdefault(key,[])
                value=(v.value.count,v.value.digest) if v.value is not None else (0,TreeHash.empty)
                if not log or log[-1][1]!=value:
                    log.append((date,value))
            if depth<max_depth:
                visit(v.left,depth+1);visit(v.right,depth+1)
        visit(self.geometry,0)

    def publish(self,size,records):
        head=super().publish(size,records)
        self.capacities.append(self.capacity)
        covered=set()
        for (capacity,start,width),event in reversed(self.pending):
            if capacity!=self.capacity:
                break
            if any((start&-(1<<h),1<<h) in covered for h in range(width.bit_length()-1,capacity.bit_length())):
                continue
            self.events.setdefault((capacity,start,width),[]).append(event)
            covered.add((start,width))
            while (start^width,width) in covered:
                covered.remove((start^width,width))
                covered.remove((start,width))
                width*=2
                start &= -width
                covered.add((start,width))
        self.pending.clear()
        if not self.keep_native:
            self.heads[-1]=Head(head.size,head.count,head.digest,None)
        return head

    def snapshot(self,epoch):
        if self.keep_native:
            return super().snapshot(epoch)
        from pascal_packed_archive import PackedView
        require(epoch==len(self.heads)-1,'read earlier issuer states from a detached scatter archive')
        h=self.heads[epoch]
        return PackedView(self,Head(h.size,h.count,h.digest,self.geometry.value))


def _dates(log,when):
    return bisect_right(log,when,key=lambda v:v.at)-1


class Archive:
    def __init__(self,writer,records):
        self.cutoff=writer.cutoff
        self.heads=[Head(h.size,h.count,h.digest,None) for h in writer.heads]
        self.capacities=list(writer.capacities)
        self.arrivals=list(writer.arrivals)
        self.events={k:v.copy() for k,v in writer.events.items()}
        self.saved={k:v.copy() for k,v in writer.saved.items()}
        self._install(records)

    def _install(self,records):
        self.order=Order(self.arrivals)
        self.raw_hashes={p:TreeHash.leaf(records[p]) for p in {p for _,p in self.arrivals}}
        self.leaves=[occurrence(k,p,self.raw_hashes[p]) for k,p in self.order.keys]
        self.masters={}
        self.records=records

    def master(self,cap):
        if cap not in self.masters:
            self.masters[cap]=geometry(cap,lambda i:SlotTree(i,i+1),_parent,self.cutoff)[0]
        return self.masters[cap]

    def snapshot(self,epoch):
        require(type(epoch) is int and 0<=epoch<len(self.heads),'unknown archived calendar')
        return View(self,epoch)


class View:
    def __init__(self,archive,epoch):
        self.archive,self.epoch=archive,epoch
        self.head=archive.heads[epoch]
        self.capacity=archive.capacities[epoch]
        self.hashes=0
        self.lookups=0
        self.term_at=lru_cache(maxsize=None)(self._term_at)

    def _term_at(self,i):
        require(0<=i<self.capacity,'slot outside historical phase')
        self.lookups+=1
        event=None
        for level in range(self.capacity.bit_length()):
            width=1<<level
            start=i&-width
            log=self.archive.events.get((self.capacity,start,width))
            if log:
                date=_dates(log,self.head.count)
                if date>=0 and (event is None or log[date].at>event.at):
                    event,lo,w=log[date],start,width
        if event is None:
            return None
        def preceding(offset):
            return (2*event.count*offset+w-1)//(2*w)
        j=preceding(i-lo)
        if preceding(i+1-lo)==j:
            return None
        return self.archive.order.select(event.at,event.rank+j)

    def locate(self,id_):
        lo,hi=0,self.capacity
        while lo<hi:
            mid=(lo+hi)//2
            pos=mid
            while pos<self.capacity and self.term_at(pos) is None:
                pos+=1
            if pos==self.capacity or self.term_at(pos)>=id_:
                hi=mid
            else:
                lo=pos+1
        while lo<self.capacity and self.term_at(lo) is None:
            lo+=1
        require(lo<self.capacity and self.term_at(lo)==id_,'lost historical source occurrence')
        return lo

    def _cached(self,node):
        log=self.archive.saved.get((self.capacity,node.first,node.stop-node.first))
        if log:
            date=bisect_right(log,self.epoch,key=lambda e:e[0])-1
            if date>=0:
                return log[date][1]
        return None

    def _subtree(self,node):
        if node.left is None:
            ref=self.term_at(node.first)
            return (0,TreeHash.empty) if ref is None else (1,self.archive.leaves[ref])
        cached=self._cached(node)
        if cached is not None:
            return cached
        a,x=self._subtree(node.left);b,y=self._subtree(node.right)
        if not a or not b:
            return (b,y) if not a else (a,x)
        self.hashes+=1
        return a+b,branch(a,x,b,y)

    def _cut(self,slots):
        if not slots:
            return []
        out=[]
        def visit(node,lo,hi):
            if lo==hi:
                count,value=self._subtree(node)
                if count:
                    out.append([0,count,value])
                return bool(count)
            if node.left is None:
                ref=self.term_at(node.first)
                k,p=self.archive.order.keys[ref]
                out.append([1,k.to_bytes(32,'big'),p,self.archive.raw_hashes[p]])
                return True
            split=bisect_left(slots,node.right.first,lo,hi)
            marker=len(out)
            out.append(2)
            left=visit(node.left,lo,split)
            right=visit(node.right,split,hi)
            if not (left and right):
                out[marker]=None
            return left or right
        visit(self.archive.master(self.capacity),0,len(slots))
        return [v for v in out if v is not None]

    def prove(self,requests,records,*,positive_only=False):
        order=self.archive.order
        n=self.head.count
        needed=set()
        outputs=set()
        for k,lo,hi,last in requests:
            validate(k,lo,hi,last,self.head.size)
            if lo==hi:
                require(not positive_only,'empty positive request')
                continue
            a,b=order.rank(n,(k,lo)),order.rank(n,(k,hi))
            if positive_only:
                require(hi==lo+1 and b==a+1,'claimed occurrence is absent')
                guards=()
            elif last:
                a=max(a,b-1);guards=(b-1,b)
            else:
                guards=(a-1,b)
            needed.update(i for i in guards if 0<=i<n)
            for j in range(a,b):
                needed.add(j)
                outputs.add(order.keys[order.select(n,j)][1])
        slots=[self.locate(order.select(n,i)) for i in sorted(needed)]
        return [b'BHposit1' if positive_only else b'BHquery1',self._cut(slots),[records[p] for p in sorted(outputs)]]


def _nums(*values):
    return b''.join(varint(v) for v in values)


def save(arc):
    """The independently retained raw corpus supplies record bodies. Custody checks use the entire file."""
    routes=sorted({k for k,p in arc.arrivals})
    ids={k:i for i,k in enumerate(routes)}
    meta=bytearray(_nums(arc.cutoff,len(routes)))
    meta.extend(b''.join(k.to_bytes(32,'big') for k in routes))
    meta.extend(varint(len(arc.arrivals)))
    for k,p in arc.arrivals:
        meta.extend(_nums(ids[k],p))
    meta.extend(varint(len(arc.heads)))
    for head,cap in zip(arc.heads,arc.capacities,strict=True):
        meta.extend(_nums(head.size,head.count,cap.bit_length()-1))
        meta.extend(head.digest)
    meta.extend(varint(len(arc.events)))
    for (capacity,start,width),rows in sorted(arc.events.items()):
        meta.extend(_nums(capacity.bit_length()-1,start//width,width.bit_length()-1,len(rows)))
        prev=0
        for event in rows:
            meta.extend(_nums(event.at-prev,event.rank,event.count))
            prev=event.at
    raw=bytearray()
    numbers={}
    meta.extend(varint(len(arc.saved)))
    for (capacity,start,width),rows in sorted(arc.saved.items()):
        meta.extend(_nums(capacity.bit_length()-1,start,width,len(rows)))
        prev=0
        for t,(size,digest) in rows:
            if digest not in numbers:
                numbers[digest]=len(numbers)
                raw.extend(digest)
            meta.extend(_nums(t-prev,size,numbers[digest]))
            prev=t
    zipped=zstandard.ZstdCompressor(level=3).compress(meta)
    return b'PScat001'+len(zipped).to_bytes(8,'big')+zipped+raw


def load(blob,records,expected_digest):
    require(len(blob)>=16 and blob[:8]==b'PScat001' and sha256(blob).digest()==expected_digest,
            'changed historical scatter archive')
    n=int.from_bytes(blob[8:16],'big')
    require(16+n<=len(blob) and (len(blob)-16-n)%32==0,'invalid historical digest column')
    reader=Reader(zstandard.ZstdDecompressor().decompress(blob[16:16+n]))
    hashes=memoryview(blob)[16+n:]
    arc=Archive.__new__(Archive)
    arc.cutoff=natural(reader)
    require(arc.cutoff>=4,'invalid historical cone')
    routes=[int.from_bytes(reader.take(32),'big') for _ in range(natural(reader))]
    require(all(a<b for a,b in zip(routes,routes[1:])),'nonincreasing route dictionary')
    arc.arrivals=[]
    for _ in range(natural(reader)):
        k,p=natural(reader),natural(reader)
        require(k<len(routes) and p<len(records),'unknown historical raw row')
        arc.arrivals.append((routes[k],p))
    arc.heads=[];arc.capacities=[]
    total=len(arc.arrivals)
    def sized_power():
        h=natural(reader)
        require(h<=max(5,(2*total+16).bit_length()),'oversized historical slot address')
        return 1<<h
    for _ in range(natural(reader)):
        sz,num,cap=natural(reader),natural(reader),sized_power()
        require(num<=total and sz<=len(records) and (not arc.heads or
                sz>arc.heads[-1].size and num>=arc.heads[-1].count),'invalid historical cut')
        arc.heads.append(Head(sz,num,reader.take(32),None))
        arc.capacities.append(cap)
    require(arc.heads and arc.heads[0]==Head(0,0,TreeHash.empty,None) and arc.heads[-1].count==total,
            'incorrect history endpoints')
    arc.events={}
    for _ in range(natural(reader)):
        cap,cell,width=sized_power(),natural(reader),sized_power()
        require((cell+1)*width<=cap,'scatter outside phase')
        key=cap,cell*width,width
        require(key not in arc.events,'repeated scatter address')
        log=arc.events[key]=[];at=0
        for _ in range(natural(reader)):
            delta,rank,count=natural(reader),natural(reader),natural(reader)
            at+=delta
            require(delta and at<=total and 0<count<=width and rank+count<=at,'invalid scatter event')
            log.append(Scatter(at,rank,count))
    arc.saved={}
    for _ in range(natural(reader)):
        cap,start,width=sized_power(),natural(reader),natural(reader)
        key=cap,start,width
        require(width and start+width<=cap and key not in arc.saved,'invalid cached geometry')
        t=0;log=arc.saved[key]=[]
        for _ in range(natural(reader)):
            delta,count,idx=natural(reader),natural(reader),natural(reader)
            t+=delta
            require(delta and t<len(arc.heads) and count<=width and (idx+1)*32<=len(hashes),'bad stored version')
            log.append((t,(count,bytes(hashes[32*idx:32*(idx+1)]))))
    reader.done()
    arc._install(records)
    return arc
