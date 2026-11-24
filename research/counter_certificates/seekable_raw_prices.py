"""Seek the raw prices and native operands of an old signed prefix without reading the rest of the log."""

from os import fstat,pread
from struct import Struct

import zstandard
import external_prefix_caps as wire
from historical_raw_prices import Archive,Credits,Query
from packed_digit_runs import require
from reader_record_prices import recreate

WORD=Struct('>Q')
TWO=Struct('>QQ')
NODE=Struct('>32sQBB')
CROSS=Struct('>QQQQ')
DIRECT=Struct('>QQ')
MAGIC=b'RQseek02'
ACTIONS=('full','opaque','fork')


def pack_archive(archive):
    n=len(archive.rows)
    require(n>0,'empty raw price archive')
    coded=bytearray(MAGIC)
    raw_offsets=len(coded)
    data=bytearray()
    for i,row in enumerate(archive.rows):
        coded.extend(WORD.pack(len(data)))
        desc=archive.quotes(i)
        data.extend(WORD.pack(len(row))+row+wire.encode([(i-j,size,tag) for j,size,tag in desc]))
    coded.extend(WORD.pack(len(data)))
    raw_start=len(coded)
    coded.extend(data)
    perfect=len(coded)
    for i in range(n):
        end=i+1
        for j in range((end&-end).bit_length()):
            width=1<<j
            v=archive.perfect[end-width,width]
            require(v.all_cost==v.full,'unexpected whole-block price')
            coded.extend(NODE.pack(v.digest,v.full,v.hash_cost,ACTIONS.index(v.hash_action)))
    offsets=len(coded)
    cap=archive.credits.cap
    count=0
    for mid in range(cap):
        coded.extend(WORD.pack(count))
        if mid:
            half=mid&-mid
            count+=len(archive.credits.lists.get((mid-half,2*half),()))
    coded.extend(WORD.pack(count))
    entries=len(coded)
    cascading=isinstance(archive.credits,Credits)
    for mid in range(1,cap):
        half=mid&-mid
        for step in archive.credits.lists.get((mid-half,2*half),()):
            coded.extend(CROSS.pack(step.time,step.credit,step.left,step.right) if cascading else DIRECT.pack(*step))
    header=wire.encode([n,cap,cascading,raw_offsets,raw_start,perfect,offsets,entries])
    coded.extend(header)
    coded.extend(WORD.pack(len(header)))
    return bytes(coded)


class LazyNode:
    __slots__=('start','end','width','bank','digest','full','hash_cost','hash_action')
    body_cost=1
    body_action='skip'
    all_action='full'
    required=False

    def __init__(self,bank,a,w,digest,full,hash_cost,action):
        self.bank=bank
        self.start,self.end,self.width=a,a+w,w
        self.digest,self.full,self.hash_cost=digest,full,hash_cost
        require(action<len(ACTIONS),'invalid raw hash action')
        self.hash_action=ACTIONS[action]

    @property
    def all_cost(self):
        return self.full

    @property
    def left(self):
        return self.bank.perfect[self.start,self.width//2] if self.width>1 else None

    @property
    def right(self):
        return self.bank.perfect[self.start+self.width//2,self.width//2] if self.width>1 else None


class PerfectNodes:
    def __init__(self,bank):
        self.bank=bank

    def __getitem__(self,address):
        a,w=address
        require(w>0 and w&(w-1)==0 and a>=0 and a%w==0 and a+w<=self.bank.n,'invalid perfect tree address')
        end=a+w-1
        slot=2*end-end.bit_count()+w.bit_length()-1
        ptr=self.bank.perfect_at+NODE.size*slot
        return LazyNode(self.bank,a,w,*NODE.unpack(self.bank.take(ptr,NODE.size)))


class DiskCredits:
    def __init__(self,bank):
        self.bank=bank
        self.struct=CROSS if bank.cascading else DIRECT

    def span(self,a,width):
        if width==1:
            return 0,0
        mid=a+width//2
        pos=self.bank.offsets+WORD.size*mid
        return TWO.unpack(self.bank.take(pos,TWO.size))

    def step(self,i):
        return self.struct.unpack(self.bank.take(self.bank.entries+self.struct.size*i,self.struct.size))

    def lower(self,lo,hi,n):
        while lo<hi:
            m=(lo+hi)//2
            if self.step(m)[0]<n:
                lo=m+1
            else:
                hi=m
        return lo

    def start(self,n):
        cap=1<<(n-1).bit_length()
        if not self.bank.cascading or cap==n:
            return cap,0
        a,b=self.span(0,cap)
        return cap,self.lower(a,b,n)-a

    def descend(self,a,width,count,right,n):
        lo,hi=self.span(a,width)
        if self.bank.cascading:
            prev=self.step(lo+count-1) if count else (0,0,0,0)
            half=width//2
            l,r=self.span(a+int(right)*half,half)
            cursor=prev[3 if right else 2]
            if cursor<r-l and self.step(l+cursor)[0]<n:
                cursor+=1
            return cursor,prev[1]
        if lo==hi or self.step(lo)[0]>=n:
            return 0,0
        latest=self.step(hi-1)
        if latest[0]<n:
            return 0,latest[1]
        return 0,self.step(self.lower(lo,hi,n)-1)[1]


class DiskArchive:
    _parent=staticmethod(Archive._parent)

    def __init__(self,file):
        self.fd=file.fileno()
        self.length=fstat(self.fd).st_size
        self.reads=self.read_bytes=0
        require(self.take(0,8)==MAGIC,'wrong raw price archive')
        size=WORD.unpack(self.take(self.length-8,8))[0]
        require(size<=256,'oversized raw archive header')
        self.n,self.cap,self.cascading,self.rows_at,self.data_at,self.perfect_at,self.offsets,self.entries=wire.decode(
            self.take(self.length-size-8,size))
        require(type(self.n) is int and self.n>0 and self.cap==1<<(self.n-1).bit_length() and
                8<=self.rows_at<=self.data_at<=self.perfect_at<=self.offsets<=self.entries<=self.length-8-size,
                'bad raw archive extents')
        self.credits=DiskCredits(self)
        self.perfect=PerfectNodes(self)
        self.compressor=zstandard.ZstdCompressor(level=5)

    def take(self,at,n):
        require(0<=at<=self.length and 0<=n<=self.length-at,'bad raw archive offset')
        data=pread(self.fd,n,at)
        require(len(data)==n,'short original archive')
        self.reads+=1;self.read_bytes+=n
        return data

    def bounds(self,i):
        require(0<=i<self.n,'unavailable original record')
        a,b=TWO.unpack(self.take(self.rows_at+WORD.size*i,TWO.size))
        require(a<=b<=self.perfect_at-self.data_at,'incorrect record boundary')
        base=self.data_at+a
        size=WORD.unpack(self.take(base,8))[0]
        require(8+size<=b-a,'record body exceeds its slot')
        return base+8,size,self.data_at+b
    def record(self,i):
        base,size,end=self.bounds(i)
        return self.take(base,size),wire.decode(self.take(base+size,end-base-size))

    def tail(self,i):
        base,size,_=self.bounds(i)
        used=min(size,4096)
        return self.take(base+size-used,used)


    def root(self,n):
        require(type(n) is int and 0<n<=self.n,'invalid old source size')
        return self._root(n)

    _root=Archive._root

    def query(self,n,needed):
        return Query(self,self.root(n),needed)

    def frame(self,a,b):
        out=bytearray(b'I')
        for i in range(a,b):
            raw,offers=self.record(i)
            d,size,tag=min((q for q in offers if 0<=q[0]<=i-a),key=lambda q:q[1])
            base=self.tail(i-d) if d else None
            encoded=recreate(raw,base,d,tag,self.compressor)
            require(len(encoded)==size,'different source encoding than the quoted price')
            out.extend(encoded)
        return bytes(out)
