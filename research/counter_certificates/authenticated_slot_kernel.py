"""Open only touched cells of an original-group virtual frontier and its reversible skew-binary bag."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from balance_radix import Head
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from vindex_history import digest, uint


FRONT,BAG=b"OSfront1",b"OSskew01"
NO_FRONT=sha256(b"OSemptyF").digest()
NO_BAG=sha256(b"OSemptyB").digest()
SIZES={FRONT:121,BAG:145}


def reference(r):
    item=hist.Ref(r.number(8),r.number(8),r.number(8),r.take(32))
    item.encode()
    return item


def named_head(scope,key,ref,side):
    require(digest(scope) and type(key) is int and 0<=key<1<<256 and digest(side),"invalid group namespace or auxiliary state")
    tag=sha256(b"OSkey001"+scope+key.to_bytes(32,"big")+ref.encode()+side).digest()
    return Head(ref.last+1,ref.count,tag)


@dataclass(frozen=True,slots=True)
class Key:
    groups:int
    virtual:int
    front:bytes
    bag:bytes
    root:object

    def fields(self):
        require(self.root is not None and uint(self.groups) and 0<self.groups<=self.root.count
                and type(self.virtual) is int and self.root.count<=self.virtual<4*self.root.count
                and digest(self.front) and self.front!=NO_FRONT and digest(self.bag) and self.bag!=NO_BAG,
                "incorrect live occurrence frontier")
        return pack(">Q",self.groups)+self.virtual.to_bytes(16,"big")+self.front+self.bag

    def side(self):
        return sha256(b"OSside01"+self.fields()).digest()

    def head(self,scope,key):
        return named_head(scope,key,self.root,self.side()) if self.root is not None else None

    def wire(self):
        return self.fields()+self.root.encode()

    @classmethod
    def read(cls,r):
        v=cls(r.number(8),r.number(16),r.take(32),r.take(32),reference(r))
        v.fields()
        return v


EMPTY=Key(0,0,NO_FRONT,NO_BAG,None)


class Access:
    """One ordered opening stream. New cells and repeated reads of an old cell are free on the wire."""
    def __init__(self,*,archive=None,packet=None,join=hist.join,disclose=True):
        require((archive is None)!=(packet is None),"ambiguous slot-cell prover/reader mode")
        self.archive=archive
        self.reader=Reader(packet) if archive is None else None
        self.known={}
        self.out=bytearray()
        self.joiner=join
        self.disclose=disclose
        self.reads=self.writes=self.joins=self.pushes=self.pops=0

    def load(self,kind,address):
        if address not in self.known:
            if self.reader is None:
                value=self.archive.get(address)
                require(type(value) is bytes and len(value)==SIZES[kind],"unavailable earlier frontier cell")
                if self.disclose:
                    self.out.extend(value)
            else:
                value=self.reader.take(SIZES[kind])
            require(sha256(kind+value).digest()==address,"unbound earlier frontier or skew cell")
            self.known[address]=(kind,value)
            self.reads+=1
        expected,value=self.known[address]
        require(expected==kind,"different frontier cell type")
        return Reader(value)

    def put(self,kind,value):
        require(len(value)==SIZES[kind],"wrong native cell structure")
        address=sha256(kind+value).digest()
        self.known[address]=(kind,value)
        self.writes+=1
        return address

    def join(self,a,b):
        self.joins+=1
        return self.joiner(a,b)

    def finish(self):
        if self.reader is not None:
            self.reader.done()
        return bytes(self.out)

    def store(self):
        require(self.archive is not None,"unavailable slot publication archive")
        self.archive.update((h,x[1]) for h,x in self.known.items())


def _front(access,address):
    r=access.load(FRONT,address)
    h,ref,previous,saved=r.number(1),reference(r),r.take(32),r.take(32)
    r.done()
    require(h<=66,"invalid virtual block height")
    return h,ref,previous,saved


def _bag(access,address):
    r=access.load(BAG,address)
    rank,value,aggregate,tail=r.number(1),reference(r),reference(r),r.take(32)
    r.done()
    require(rank<64,"invalid skew block rank")
    return rank,value,aggregate,tail


def append(old,group,access):
    """One authenticated group update, conditional on the old key head and the actual complete source row."""
    require(type(old) is Key and type(group) is hist.Ref,"invalid original group update")
    group.encode()
    require(old==EMPTY if old.root is None else old.root.last<group.first,"out-of-order original group")
    height=(group.count-1).bit_length()
    width=1<<height
    front,bag=old.front,old.bag
    result=None
    def pop_below(limit,suffix):
        nonlocal front,bag
        previous_height=-1
        while front!=NO_FRONT:
            h,older,rest,saved=_front(access,front)
            require(h>previous_height,"unordered prior frontier")
            if h>=limit:
                break
            suffix=older if suffix is None else access.join(older,suffix)
            front,bag=rest,saved
            previous_height=h
            access.pops+=1
        return suffix
    def push(h,peak):
        nonlocal front,bag,result
        old_bag=previous=bag
        rank=0
        value=peak
        old_aggregate=None
        if previous!=NO_BAG:
            r1,newer,old_aggregate,tail=_bag(access,previous)
            if tail!=NO_BAG:
                r2,older,_,ancestor=_bag(access,tail)
                require(r2>=r1,"unordered skew-binary ranks")
                if r1==r2:
                    rank=r1+1
                    value=access.join(older,access.join(newer,peak))
                    previous=ancestor
                    old_aggregate=None if ancestor==NO_BAG else _bag(access,ancestor)[2]
        result=value if old_aggregate is None else access.join(old_aggregate,value)
        bag=access.put(BAG,bytes([rank])+value.encode()+result.encode()+previous)
        front=access.put(FRONT,bytes([h])+peak.encode()+front+old_bag)
        access.pushes+=1
    def block(start,value):
        end=start+width
        h=(end&-end).bit_length()-1
        value=pop_below(h,value)
        if value is not None:
            push(h,value)
        return end
    start=old.virtual
    if start%width:
        partial=pop_below(height,None)
        start=block(start-start%width,partial)
    end=block(start,group)
    require(result is not None and result.count==(0 if old.root is None else old.root.count)+group.count
            and result.first==(group.first if old.root is None else old.root.first) and result.last==group.last,
            "different aggregate source occurrence range")
    key=Key(old.groups+1,end,front,bag,result)
    key.fields()
    return key
