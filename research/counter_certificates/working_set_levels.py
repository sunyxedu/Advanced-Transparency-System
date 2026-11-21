"""A hash-authenticated directory of distinct live items in recency order, moved in publication batches."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from batch_hash_frontier import order
from monotone_graph import Reader
from packed_digit_runs import require
from vindex_history import digest, uint


@dataclass(frozen=True, slots=True)
class Node:
    root: bytes
    left: object = None
    right: object = None
    value: bytes | None = None


@dataclass(frozen=True, slots=True)
class Level:
    extent: int
    tree: Node | None


class Suite:
    def __init__(self, scope, bits):
        require(digest(scope) and type(bits) is int and 1 <= bits <= 60, 'invalid live tier parameters')
        self.scope, self.bits = scope, bits
        self.zeros = [sha256(b'WDempty1'+scope).digest()]
        self.nil = sha256(b'WDnil001'+scope+bytes([bits])).digest()

    def zero(self,height):
        while len(self.zeros)<=height:
            self.zeros.append(self.join(len(self.zeros),self.zeros[-1],self.zeros[-1]))
        return self.zeros[height]

    def leaf(self,value):
        return sha256(b'WDleaf01'+self.scope+value).digest()

    def join(self,height,left,right):
        return sha256(b'WDnode01'+self.scope+bytes([height])+left+right).digest()

    def payload(self,j,extent,root):
        return sha256(b'WDtier01'+self.scope+bytes([j])+pack('>Q',extent)+root).digest()

    def link(self,payload,tail):
        return sha256(b'WDlink01'+self.scope+payload+tail).digest()

    def root(self,count,levels,top):
        return sha256(b'WDroot01'+self.scope+pack('>BBQ',self.bits,levels,count)+top).digest()

    def value(self,node,height):
        return self.zero(height) if node is None else node.root

    def branch(self,height,left,right):
        if left is None and right is None:
            return None
        return Node(self.join(height,self.value(left,height-1),self.value(right,height-1)),left,right)

    def build(self,slots,lo,height):
        if lo >= len(slots):
            return None
        if height == 0:
            v = slots[lo]
            return None if v is None else Node(self.leaf(v),value=v)
        mid = lo+(1 << (height-1))
        return self.branch(height,self.build(slots,lo,height-1),self.build(slots,mid,height-1))

    def verify(self,root,count,tag,packet):
        require(digest(root) and uint(count) and count < 1<<self.bits and digest(tag), 'bad live membership input')
        r = Reader(packet)
        require(r.take(8)==b'WDpoint1','wrong live membership format')
        levels,j,slot,extent = r.number(1),r.number(1),r.number(8),r.number(8)
        require(j < levels <= self.bits and slot < extent <= min(count,2<<j), 'invalid live slot')
        prefix = [r.take(32) for _ in range(j)]
        node = self.leaf(tag)
        mask = r.number(8)
        require(mask < 2<<j,'extra live siblings')
        pos = slot
        for h in range(j+1):
            sibling = r.take(32) if mask>>h & 1 else self.zero(h)
            require(not(mask>>h & 1) or sibling!=self.zero(h),'explicit empty live sibling')
            node = self.join(h+1,sibling,node) if pos&1 else self.join(h+1,node,sibling)
            pos >>= 1
        tail = self.nil if j+1==levels else r.take(32)
        top = self.link(self.payload(j,extent,node),tail)
        for payload in reversed(prefix):
            top = self.link(payload,top)
        r.done()
        require(self.root(count,levels,top)==root,'different live membership root')

    def verify_move(self,root,count,removed,added,packet):
        return _transfer(self,root,count,removed,added,None,packet)[0]


def slots_of(level,height):
    out=[]
    def visit(node,lo,h):
        if lo >= level.extent:
            return
        if node is None:
            out.extend([None]*min(1<<h,level.extent-lo))
        elif h==0:
            out.append(node.value)
        else:
            visit(node.left,lo,h-1)
            visit(node.right,lo+(1<<(h-1)),h-1)
    visit(level.tree,0,height)
    return out


def _full(s,j,count,old,reader,wire):
    if reader is None:
        values=slots_of(old,j+1)
        n=len(values)
        mask=bytearray((n+7)//8)
        for i,v in enumerate(values):
            if v is not None:
                mask[i//8] |= 1<<(i%8)
        wire.extend(pack('>Q',n)+mask+b''.join(v for v in values if v is not None))
    else:
        n=reader.number(8)
        require(n<=min(2<<j,count),'oversized disclosed live tier')
        mask=reader.take((n+7)//8)
        require(not(n%8) or mask[-1] < 1<<(n%8),'invalid live tier bitmap')
        values=[reader.take(32) if mask[i//8]>>(i%8)&1 else None for i in range(n)]
        old=Level(n,s.build(values,0,j+1))
    return s.payload(j,n,s.value(old.tree,j+1)),values


def _sparse(s,j,count,old,selected,reader,wire):
    making=reader is None
    n=old.extent if making else reader.number(8)
    require(selected[-1][0]<n<=min(2<<j,count),'sparse live slot outside allocated tier')
    opaque=[]
    if not making:
        amount=reader.number(4)
        require(amount*36<=len(reader.data)-reader.at,'oversized live frontier')
        for _ in range(amount):
            i,d=reader.number(4),reader.take(32)
            require(not opaque or opaque[-1][0]<i,'unordered live frontier')
            opaque.append((i,d))
    cursor=missing=used=0
    def visit(node,start,h):
        nonlocal cursor,missing,used
        if cursor==len(selected) or selected[cursor][0]>=start+(1<<h):
            if making:
                d=s.value(node,h)
                if d!=s.zero(h):
                    opaque.append((missing,d))
            elif used<len(opaque) and opaque[used][0]==missing:
                d=opaque[used][1]
                require(d!=s.zero(h),'explicit default live frontier')
                node=Node(d)
                used+=1
            else:
                d=s.zero(h)
                node=None
            missing+=1
            return d,node
        if h==0:
            pos,tag=selected[cursor]
            require(pos==start and (not making or node is not None and node.value==tag),'stale live replacement')
            cursor+=1
            return s.leaf(tag),None
        a,x=visit(node.left if node else None,start,h-1)
        b,y=visit(node.right if node else None,start+(1<<(h-1)),h-1)
        return s.join(h,a,b),s.branch(h,x,y)
    root,new=visit(old.tree if making else None,0,j+1)
    require(cursor==len(selected) and (making or used==len(opaque)), 'unused live frontier')
    if making:
        wire.extend(pack('>QI',n,len(opaque)))
        for i,d in opaque:
            wire.extend(pack('>I',i)+d)
    return s.payload(j,n,root),Level(n,new)


def _transfer(s,root,count,removed,added,archive,packet):
    making=archive is not None
    require(uint(count) and digest(root) and len(removed)<=min(count,len(added)) and all(map(digest,added)),
            'invalid native live update')
    after=count+len(added)-len(removed)
    require(after<1<<s.bits and len(set(added))==len(added),'live capacity or duplicate new identity')
    if not added:
        require(not removed and (making or packet==b''),'unused empty live update')
        return root,b'',None
    by_level={}
    for j,slot,tag in removed:
        require(uint(j) and j<s.bits and uint(slot) and slot<2<<j and digest(tag),'invalid live location')
        targets=by_level.setdefault(j,{})
        require(slot not in targets,'repeated live slot')
        targets[slot]=tag
    reader=None if making else Reader(packet)
    wire=bytearray(b'WDmove01')
    if reader:
        require(reader.take(8)==wire,'wrong live move format')
        opened=reader.number(1)
    else:
        opened=len(archive.levels)
        wire.append(opened)
    require(opened<=s.bits and bool(opened)==bool(count) and max(by_level,default=-1)<opened,'invalid entering level count')
    b=len(added).bit_length()-1
    last=max(by_level,default=-1)
    fresh=list(reversed(added))
    cursor=0
    small=[]
    incoming=[]
    before_payloads,after_payloads=[],[]
    rebuilt,forget,place={},[],[]
    stats=dict(scanned=0,deep_arrivals=0,full_levels=0,sparse_levels=0)
    for j in range(s.bits):
        if j>b and not incoming and j>last:
            break
        old=archive.levels[j] if making and j<opened else None
        marked=by_level.get(j,{})
        c=1<<j
        if j<=b or incoming:
            if j<opened:
                before,values=_full(s,j,count,old,reader,wire)
            else:
                before,values=None,[]
            for slot,tag in marked.items():
                require(slot<len(values) and values[slot]==tag,'different live item in rebuilt tier')
            survivors=[v for slot,v in enumerate(values) if v is not None and slot not in marked]
            if making:
                forget.extend(v for v in values if v is not None)
            stats['scanned']+=len(values)
            stats['full_levels']+=1
            if j<b:
                retained=fresh[cursor:cursor+c]
                cursor+=c
                small.extend(survivors)
            else:
                if j==b:
                    incoming=fresh[cursor:]+small
                else:
                    stats['deep_arrivals']+=len(incoming)
                items=incoming+survivors
                if len(items)>2*c:
                    retained,incoming=items[:c],items[c:]
                else:
                    retained,incoming=items,[]
            level=Level(len(retained),s.build(retained,0,j+1))
            if making:
                place.extend((v,(j,slot)) for slot,v in enumerate(retained))
        elif marked:
            selected=[(i,marked[i]) for i in order(list(marked),2*c)]
            before,level=_sparse(s,j,count,old,selected,reader,wire)
            if making:
                forget.extend(marked.values())
            stats['sparse_levels']+=1
        else:
            before=archive.payloads[j] if making else reader.take(32)
            if making:wire.extend(before)
            before_payloads.append(before)
            after_payloads.append(before)
            continue
        before_payloads.append(before)
        after_payloads.append(s.payload(j,level.extent,s.value(level.tree,j+1)))
        if making:rebuilt[j]=level
    require(not incoming,'live tier overflow')
    stop=len(before_payloads)
    if stop>=opened:
        tail=s.nil
    elif making:
        tail=archive.heads[stop]
        wire.extend(tail)
    else:
        tail=reader.take(32)
    if reader:reader.done()
    original=tail
    heads=[tail]*(stop+1)
    for j in reversed(range(stop)):
        if j<opened:
            original=s.link(before_payloads[j],original)
        heads[j]=s.link(after_payloads[j],heads[j+1])
    require(s.root(count,opened,original)==root,'different entering live directory')
    update=(rebuilt,forget,place,after_payloads,heads,stats)
    return s.root(after,max(opened,stop),heads[0]),bytes(wire),update


class Archive:
    def __init__(self,suite):
        self.s=suite
        self.levels=[]
        self.payloads=[]
        self.heads=[suite.nil]
        self.locations={}
        self.root=suite.root(0,0,self.heads[0])
        self.stats={}

    def move(self,removed,added):
        require(all(t in self.locations for t in removed) and all(t not in self.locations for t in added),
                'unknown live identity or nonfresh addition')
        selected=[(*self.locations[t],t) for t in removed]
        root,wire,update=_transfer(self.s,self.root,len(self.locations),selected,added,self,None)
        if update is not None:
            rebuilt,forget,place,payloads,heads,self.stats=update
            for t in forget:del self.locations[t]
            self.locations.update(place)
            if len(payloads)>len(self.levels):
                self.levels.extend([Level(0,None)]*(len(payloads)-len(self.levels)))
            for j,level in rebuilt.items():self.levels[j]=level
            self.payloads[:len(payloads)]=payloads
            self.heads[:len(heads)]=heads
            self.root=root
        return selected,wire

    def opening(self,tag):
        require(tag in self.locations,'unknown live item')
        j,slot=self.locations[tag]
        level=self.levels[j]
        node=level.tree
        siblings=[]
        for h in reversed(range(j+1)):
            right=slot>>h&1
            siblings.append(self.s.value(node.left if right else node.right,h))
            node=node.right if right else node.left
        require(node.value==tag,'incorrect live locator')
        mask=0
        values=[]
        for h,d in enumerate(reversed(siblings)):
            if d!=self.s.zero(h):
                mask|=1<<h
                values.append(d)
        tail=[] if j+1==len(self.levels) else [self.heads[j+1]]
        return b''.join([b'WDpoint1',pack('>BBQQ',len(self.levels),j,slot,level.extent),*self.payloads[:j],
                         pack('>Q',mask),*values,*tail])
