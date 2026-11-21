"""A persistent numeric slot directory with authenticated short updates and shared immutable base pages."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import cbor2
from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Pin:
    updates: int
    root: bytes

    def encode(self):
        return pack(">Q",self.updates)+self.root


@dataclass(frozen=True,slots=True)
class Node:
    root: bytes
    data: bytes
    base: object = None


@dataclass(frozen=True,slots=True)
class Base:
    children: tuple
    hashes: tuple
    uniform: bool = False

    @property
    def root(self):
        return self.hashes[-1] if self.uniform else self.hashes[1]

    def expanded(self,degree):
        return [self.children[0]]*degree if self.uniform else list(self.children)

    def branch(self,index,degree):
        if self.uniform:
            return self.children[0],list(self.hashes[:-1])
        at = degree+index
        path = []
        while at > 1:
            path.append(self.hashes[at^1])
            at >>= 1
        return self.children[index],path

    def subtree(self,index,radix_bits):
        return self.hashes[radix_bits+1-index.bit_length()] if self.uniform else self.hashes[index]


class Profile:
    def __init__(self,context,radix_bits,levels,capacity,value_bytes,*,increments=True):
        require(type(context) is bytes and len(context)==32 and type(radix_bits) is int and 1 <= radix_bits <= 14
                and type(levels) is int and levels >= 1 and levels*radix_bits <= 64
                and type(capacity) is int and 1 <= capacity < 1 << 32
                and type(value_bytes) is int and 1 <= value_bytes <= 8 and type(increments) is bool,"invalid slot geometry")
        self.bits,self.levels,self.capacity,self.vb,self.increments = radix_bits,levels,capacity,value_bytes,increments
        self.degree = 1 << radix_bits
        self.sb = (radix_bits*levels+7)//8
        self.width = self.sb+(0 if increments else value_bytes)
        self.limit = 1 << (radix_bits*levels)
        self.max_value = (1 << (value_bytes*8))-1
        self.context = sha256(b"short-slot-profile-1"+context+pack(">BBIBB",radix_bits,levels,capacity,value_bytes,increments)).digest()
        data = bytes(self.degree*self.vb)
        self.empty = [None,Node(self.leaf(data),data)]
        for rank in range(2,levels+1):
            levels = [self.empty[-1].root]
            for height in range(1,self.bits+1):
                levels.append(self.combine(rank,height,levels[-1],levels[-1]))
            base = Base((self.empty[-1],),tuple(levels),True)
            self.empty.append(Node(self.page(rank,base.root,b""),b"",base))

    def leaf(self,values):
        return sha256(b"sv-leaf"+self.context+values).digest()

    def page(self,rank,base,pending):
        return sha256(b"sv-page"+self.context+bytes([rank])+base+pending).digest()

    def combine(self,rank,height,left,right):
        return sha256(b"sv-pair"+self.context+bytes([rank,height])+left+right).digest()

    def tree(self,rank,roots):
        require(len(roots) == self.degree and all(type(v) is bytes and len(v)==32 for v in roots),"invalid child roots")
        a = [b""]*self.degree+list(roots)
        first = self.degree
        for height in range(1,self.bits+1):
            first //= 2
            for i in range(first,2*first):
                a[i] = self.combine(rank,height,a[2*i],a[2*i+1])
        return tuple(a)

    def digit(self,slot,rank):
        return (slot >> (self.bits*(rank-1))) & (self.degree-1)

    def event(self,slot,value=1):
        require(type(slot) is int and 0 <= slot < self.limit and type(value) is int and 0 <= value <= self.max_value
                and (not self.increments or value==1),"invalid slot event")
        return slot.to_bytes(self.sb,"big")+(b"" if self.increments else value.to_bytes(self.vb,"big"))

    def entries(self,raw,lo,rank):
        require(type(raw) is bytes and len(raw)%self.width==0,"malformed packed slot events")
        stop = lo+(1 << (rank*self.bits))
        for off in range(0,len(raw),self.width):
            event = raw[off:off+self.width]
            slot = int.from_bytes(event[:self.sb],"big")
            require(lo <= slot < stop,"short event routed outside its page")
            yield slot,1 if self.increments else int.from_bytes(event[self.sb:],"big"),event

    def grouped(self,raw,lo,rank):
        result = {}
        for slot,_,event in self.entries(raw,lo,rank):
            result.setdefault(self.digit(slot,rank),bytearray()).extend(event)
        return sorted((key,bytes(value)) for key,value in result.items())

    def applied(self,old,value):
        new = old+value if self.increments else value
        require(new <= self.max_value,"slot counter overflow")
        return new

    def changed_leaf(self,old,raw,lo):
        require(type(old) is bytes and len(old)==self.degree*self.vb,"invalid old slot values")
        body = bytearray(old)
        for slot,value,_ in self.entries(raw,lo,1):
            off = (slot-lo)*self.vb
            before = int.from_bytes(body[off:off+self.vb],"big")
            body[off:off+self.vb] = self.applied(before,value).to_bytes(self.vb,"big")
        return bytes(body)

    def checked_pin(self,pin):
        require(type(pin) is Pin and type(pin.updates) is int and 0 <= pin.updates < 1 << 64
                and type(pin.root) is bytes and len(pin.root)==32
                and (not self.increments or pin.updates <= self.max_value),"invalid slot checkpoint")

    def next_count(self,pin):
        self.checked_pin(pin)
        count = pin.updates+1
        require(count < 1 << 64 and (not self.increments or count <= self.max_value),"slot horizon exceeded")
        return count


def decode(packet):
    require(type(packet) is bytes,"invalid slot proof")
    rows = cbor2.loads(packet)
    require(type(rows) is list and cbor2.dumps(rows,canonical=True)==packet,"malformed or trailing slot witness")
    return rows


class Archive:
    def __init__(self,p):
        self.p = p
        self.roots = [p.empty[-1]]

    @property
    def pin(self):
        return Pin(len(self.roots)-1,self.roots[-1].root)

    def _edit(self,old,lo,rank,events,tape):
        p = self.p
        if rank == 1:
            tape.append(old.data)
            new = p.changed_leaf(old.data,events,lo)
            return Node(p.leaf(new),new)
        base = old.base
        pending = old.data+events
        if len(pending) < p.capacity*p.width:
            tape.append([base.root,old.data])
        else:
            children = base.expanded(p.degree)
            tape.append([[n.root for n in children],old.data])
            for i,part in p.grouped(pending,lo,rank):
                start = lo+(i << (p.bits*(rank-1)))
                children[i] = self._edit(children[i],start,rank-1,part,tape)
            base = Base(tuple(children),p.tree(rank,[n.root for n in children]))
            pending = b""
        return Node(p.page(rank,base.root,pending),pending,base)

    def append(self,slot,value=1):
        p = self.p
        p.next_count(self.pin)
        tape = []
        new = self._edit(self.roots[-1],0,p.levels,p.event(slot,value),tape)
        packet = cbor2.dumps(tape,canonical=True)
        self.roots.append(new)
        return packet

    def opening(self,pin,slot):
        p = self.p
        p.checked_pin(pin)
        require(pin.updates < len(self.roots) and self.roots[pin.updates].root == pin.root,"unknown old checkpoint")
        require(type(slot) is int and 0 <= slot < p.limit,"invalid requested slot")
        node = self.roots[pin.updates]
        rows = []
        for rank in reversed(range(2,p.levels+1)):
            i = p.digit(slot,rank)
            child,siblings = node.base.branch(i,p.degree)
            rows.append([node.data,siblings])
            node = child
        return cbor2.dumps([node.data,rows],canonical=True)

    def opening_many(self,pin,slots):
        p = self.p
        p.checked_pin(pin)
        require(pin.updates < len(self.roots) and self.roots[pin.updates].root == pin.root,"unknown old checkpoint")
        keys = ordered_slots(p,slots)
        tape = []
        def walk(node,rank,group):
            if node is p.empty[rank]:
                tape.append(None)
            elif rank == 1:
                tape.append(node.data)
            else:
                by_digit = slot_groups(p,rank,group)
                hidden = [node.base.subtree(i,p.bits) for level in holes(p.degree,by_digit) for i in level]
                tape.append([node.data,hidden])
                for j,part in by_digit.items():
                    walk(node.base.children[0 if node.base.uniform else j],rank-1,part)
        if keys: walk(self.roots[pin.updates],p.levels,keys)
        return cbor2.dumps(tape,canonical=True)


def transition(p,pin,slot,value,packet,*,work=None):
    next_count = p.next_count(pin)
    rows = iter(decode(packet))
    def visit(root,lo,rank,events):
        row = next(rows,None)
        if work is not None: work["visits"] += 1
        if rank == 1:
            require(type(row) is bytes and len(row)==p.degree*p.vb and p.leaf(row)==root,"wrong previous terminal")
            return p.leaf(p.changed_leaf(row,events,lo))
        require(type(row) is list and len(row)==2 and type(row[1]) is bytes
                and len(row[1])%p.width==0 and len(row[1])<p.capacity*p.width,"wrong pending header")
        base,old = row
        # Check canonical old routing even if the new page stays open.
        for _ in p.entries(old,lo,rank): pass
        pending = old+events
        if len(pending) < p.capacity*p.width:
            require(type(base) is bytes and len(base)==32 and p.page(rank,base,old)==root,"wrong unchanged base")
            return p.page(rank,base,pending)
        require(type(base) is list and p.page(rank,p.tree(rank,base)[1],old)==root,"wrong old child table")
        if work is not None:
            work["flushes"] += 1
            work["child_roots"] += len(base)
        children = list(base)
        for i,part in p.grouped(pending,lo,rank):
            start = lo+(i << (p.bits*(rank-1)))
            children[i] = visit(children[i],start,rank-1,part)
        return p.page(rank,p.tree(rank,children)[1],b"")
    result = visit(pin.root,0,p.levels,p.event(slot,value))
    exhausted = object()
    require(next(rows,exhausted) is exhausted,"unconsumed slot update witness")
    return Pin(next_count,result)


def read(p,pin,slot,packet):
    p.checked_pin(pin)
    require(type(slot) is int and 0 <= slot < p.limit,"invalid requested slot")
    body = decode(packet)
    require(len(body)==2 and type(body[0]) is bytes and len(body[0])==p.degree*p.vb
            and type(body[1]) is list and len(body[1])==p.levels-1,"incorrect slot path")
    leaf,path = body
    off = p.digit(slot,1)*p.vb
    value = int.from_bytes(leaf[off:off+p.vb],"big")
    digest = p.leaf(leaf)
    for rank,row in enumerate(reversed(path),2):
        require(type(row) is list and len(row)==2 and type(row[0]) is bytes and len(row[0]) < p.capacity*p.width
                and type(row[1]) is list and len(row[1])==p.bits
                and all(type(h) is bytes and len(h)==32 for h in row[1]),"wrong historical slot page")
        pending,siblings = row
        i = p.digit(slot,rank)
        for height,h in enumerate(siblings,1):
            digest = p.combine(rank,height,h,digest) if i&1 else p.combine(rank,height,digest,h)
            i >>= 1
        lo = (slot >> (p.bits*rank)) << (p.bits*rank)
        for key,v,_ in p.entries(pending,lo,rank):
            if key == slot: value = p.applied(value,v)
        digest = p.page(rank,digest,pending)
    require(digest == pin.root,"slot proof opens a different root")
    return value


def ordered_slots(p,slots):
    keys = tuple(slots)
    require(all(type(i) is int and 0 <= i < p.limit for i in keys) and
            all(a < b for a,b in zip(keys,keys[1:])),"expected distinct increasing slot numbers")
    return keys


def slot_groups(p,rank,keys):
    parts = {}
    for key in keys:
        parts.setdefault(p.digit(key,rank),[]).append(key)
    return parts


def holes(degree,digits):
    active = {degree+j for j in digits}
    while 1 not in active:
        yield sorted(i^1 for i in active if i^1 not in active)
        active = {i//2 for i in active}


def read_many(p,pin,slots,packet):
    p.checked_pin(pin)
    keys = ordered_slots(p,slots)
    tape = iter(decode(packet))
    stop = object()
    def walk(rank,lo,group):
        item = next(tape,stop)
        require(item is not stop,"missing slot multiproof page")
        if item is None:
            return p.empty[rank].root,dict.fromkeys(group,0)
        if rank == 1:
            require(type(item) is bytes and len(item)==p.degree*p.vb,"wrong terminal multiproof")
            values = {}
            for slot in group:
                pos = (slot-lo)*p.vb
                values[slot] = int.from_bytes(item[pos:pos+p.vb],"big")
            return p.leaf(item),values
        require(type(item) is list and len(item)==2 and type(item[0]) is bytes and len(item[0]) < p.width*p.capacity
                and type(item[1]) is list and all(type(x) is bytes and len(x)==32 for x in item[1]),"invalid multiproof header")
        pending,opaque = item
        by_digit = slot_groups(p,rank,group)
        active,values = {},{}
        for j,part in by_digit.items():
            child,counts = walk(rank-1,lo+(j << (p.bits*(rank-1))),part)
            active[p.degree+j] = child
            values.update(counts)
        cursor = iter(opaque)
        for height,missing in enumerate(holes(p.degree,by_digit),1):
            for i in missing:
                h = next(cursor,stop)
                require(h is not stop,"missing multiproof sibling")
                active[i] = h
            active = {i:p.combine(rank,height,active[2*i],active[2*i+1]) for i in {v//2 for v in active}}
        require(next(cursor,stop) is stop,"surplus multiproof sibling")
        for slot,v,_ in p.entries(pending,lo,rank):
            if slot in values: values[slot] = p.applied(values[slot],v)
        return p.page(rank,active[1],pending),values
    values = {}
    if keys:
        root,values = walk(p.levels,0,keys)
        require(root == pin.root,"slot multiproof opens a different checkpoint")
    require(next(tape,stop) is stop,"unconsumed slot multiproof")
    return values
