"""Seekable local transport for external source permutations using either SHA queues or a fresh verifier coin."""

from contextlib import ExitStack
from hashlib import sha256
from heapq import merge
from io import BytesIO
from pathlib import Path
from secrets import randbelow
from struct import pack,unpack

import zstandard

from ct_semantic_index import varint
from packed_digit_runs import require
from verified_stream_shuffle import Banks,Tails,route_steps
from cache_reorder_lanes import select,budgeted

MAGIC=b'RTsort01'
FIELD=(1<<521)-1


def take(f,n):
    require(0<=n,'invalid byte count')
    value=f.read(n)
    if len(value)==n:return value
    pieces=[value];left=n-len(value)
    while left:
        piece=f.read(left)
        require(piece,'truncated reorder tape')
        pieces.append(piece);left-=len(piece)
    return b''.join(pieces)


def natural(f):
    v=0
    for shift in range(0,64,7):
        b=take(f,1)[0];v|=(b&127)<<shift
        if b<128:
            require(v<1<<64 and (not shift or b),'invalid reorder integer')
            return v
    raise ValueError('invalid reorder integer')


def token_hash(value):
    return int.from_bytes(sha256(b'TLperm01'+value).digest(),'big')


class Product:
    def __init__(self,challenge):
        self.r=challenge;self.v=1;self.count=0
    def add(self,value):
        self.v=self.v*(self.r-token_hash(value))%FIELD;self.count+=1
    def seal(self):return self.count,self.v


class Sender:
    def __init__(self,key):
        self.values=[];self.key=key
    def observe(self,value):
        self.values.append(value)
    def ordered(self):
        return iter(sorted(self.values,key=self.key))
    def encode(self,mode,cap,render,partition=None,cache_slots=0):
        src=self.values;n=len(src);out=BytesIO();out.write(varint(n))
        if not n:return out.getvalue(),dict(count=0,width=0,passes=0,cached=0)
        order=sorted(range(n),key=lambda i:self.key(src[i]))
        greedy=Tails();colors=[greedy.insert(self.key(v)) for v in src];width=len(greedy.items)
        cached=[]
        if mode=='budget':
            ranks=[0]*n
            for j,i in enumerate(order):ranks[i]=j
            remote,remaining_width=budgeted(ranks,cache_slots) if cache_slots else (set(range(n)),width)
            cached=[i for i in range(n) if i not in remote]
            surviving=[i for i in range(n) if i in remote]
            goal=[i for i in order if i in remote]
            if remaining_width<=cap:
                chains=Tails();lanes={i:chains.insert(self.key(src[i])) for i in surviving}
                steps=[(surviving,goal,lanes)];fmt=3 if cached else 1
            else:
                local={v:i for i,v in enumerate(surviving)}
                stages=route_steps([local[i] for i in goal],cap)
                steps=[([surviving[i] for i in old],[surviving[i] for i in new],
                        {surviving[i]:lane for i,lane in labels.items()}) for old,new,labels in stages]
                fmt=6 if cached else 2
        elif mode=='partition':
            tails={}
            for i in range(n):
                lane=partition(src[i]);key=self.key(src[i])
                require(lane not in tails or tails[lane]<key,'incorrect FIFO partition')
                tails[lane]=key
            steps=[(range(n),order,None)];fmt=4
        elif mode=='cached' and width>cap:
            ranks=[0]*n
            for j,i in enumerate(order):ranks[i]=j
            remote=select(ranks,cap)
            cached=[i for i in range(n) if i not in remote]
            tails=Tails();lanes={i:tails.insert(self.key(src[i])) for i in range(n) if i in remote}
            target=[i for i in order if i in remote];steps=[(None,target,lanes)];fmt=3
        elif mode in ('private','lattice'):
            steps=[(range(n),order,None)];fmt=0 if mode=='private' else 5
        elif width<=cap:steps=[(range(n),order,colors)];fmt=1
        else:steps=route_steps(order,cap);fmt=2
        out.write(bytes([fmt]));out.write(varint(len(steps)))
        if fmt in (3,6):
            out.write(varint(len(cached)));prev=-1
            for i in cached:out.write(varint(i-prev-1));prev=i
        if fmt in (2,6):
            for i in steps[0][0]:out.write(varint(steps[0][2][i]))
        for j,(_,permutation,lanes) in enumerate(steps):
            after=steps[j+1][2] if j+1<len(steps) else None
            for i in permutation:
                if lanes is not None:out.write(varint(lanes[i]))
                if after is not None:out.write(varint(after[i]))
                v=render(src[i]);out.write(varint(len(v)));out.write(v)
        return out.getvalue(),dict(count=n,width=width,passes=len(steps),cached=len(cached))


class Receiver:
    def __init__(self,f,key,parse,mode,cap,max_count,max_item,cache_limit,partition=None):
        self.f=f;self.key=key;self.parse=parse;self.cap=cap;self.max_item=max_item;self.partition=partition
        self.n=natural(f);require(self.n<=max_count,'reorder item count exceeds input budget')
        self.count=0;self.done=False;self.started=False;self.exceptions=set();self.local=[]
        self.r=randbelow(FIELD) if mode=='private' else None
        self.fmt={'private':0,'partition':4,'lattice':5}.get(mode,1);self.steps=0
        if self.n:
            self.fmt=take(f,1)[0];self.steps=natural(f)
            allowed={'private':(0,),'sha':(1,2),'cached':(1,3),'partition':(4,),'lattice':(5,),'budget':(1,2,3,6)}[mode]
            require(self.fmt in allowed and
                    1<=self.steps<=max(1,2*self.n.bit_length()) and (self.fmt in (2,6) or self.steps==1),
                    'invalid reorder plan')
        if self.fmt in (3,6):
            m=natural(f);require(m<=min(cache_limit,self.n),'insufficient installed local exception slots')
            prev=-1
            for _ in range(m):
                prev+=1+natural(f);require(prev<self.n,'invalid exception ordinal')
                self.exceptions.add(prev)
        self.greedy=Tails()
        self.bank=self.fresh()

    def fresh(self):
        if self.fmt==0:return Product(self.r)
        if self.fmt==5:
            from lattice_reorder_control import LtSet
            return LtSet()
        return Banks(self.cap)

    def observe(self,value):
        require(not self.started and self.count<self.n,'too many original reorder items')
        if self.count in self.exceptions:self.local.append(value)
        elif self.fmt in (0,5):self.bank.add(value)
        else:
            lane=(self.partition(value) if self.fmt==4 else self.greedy.insert(self.key(value)) if self.fmt in (1,3) else natural(self.f))
            self.bank.add(lane,value)
        self.count+=1

    def _remote(self):
        require(not self.started and self.count==self.n,'incomplete original reorder items')
        self.started=True;previous=None;seal=self.bank.seal()
        for j in range(self.steps):
            check=self.fresh();after=self.fresh()
            for _ in range(self.n-len(self.exceptions)):
                lane=natural(self.f) if self.fmt not in (0,4,5) else None
                side=natural(self.f) if j+1<self.steps else None
                size=natural(self.f);require(size<=self.max_item,'oversized normalized item')
                value=self.parse(take(self.f,size))
                if self.fmt not in (0,5):check.add(self.partition(value) if self.fmt==4 else lane,value)
                else:check.add(value)
                if side is not None:after.add(side,value)
                else:
                    key=self.key(value)
                    require(previous is None or previous<key,'noncanonical destination order')
                    previous=key
                    yield value
            require(check.seal()==seal,'unauthenticated external permutation')
            seal=after.seal()
        require(self.f.read(1)==b'','trailing reorder stream')
        self.done=True

    def ordered(self):
        if not self.local:
            yield from self._remote()
            return
        self.local.sort(key=self.key)
        previous=None
        for value in merge(self.local,self._remote(),key=self.key):
            k=self.key(value);require(previous is None or previous<k,'overlapping cached and remote tuples')
            previous=k
            yield value
        self.local.clear()

    def finish(self):
        if not self.started:
            require(next(self.ordered(),None) is None,'unused sorted source data')
        require(self.done,'incomplete sorted source data')


def package(path,streams):
    blocks=[]
    compressor=zstandard.ZstdCompressor(compression_params=zstandard.ZstdCompressionParameters.from_level(12,window_log=20))
    for v in streams:
        encoded=compressor.compress(v)
        blocks.append((1,encoded) if len(encoded)<len(v) else (0,v))
    with Path(path).open('wb') as f:
        f.write(MAGIC+bytes([len(blocks)]))
        for z,v in blocks:f.write(bytes([z])+pack('>Q',len(v)))
        for z,v in blocks:f.write(v)


class Slice:
    def __init__(self,f,n):self.f=f;self.left=n
    def read(self,n=-1):
        amount=self.left if n<0 else min(n,self.left)
        res=self.f.read(amount);self.left-=len(res);return res


class OpenPackage:
    def __init__(self,path,blocks):
        self.stack=ExitStack();self.fds=[]
        try:
            with Path(path).open('rb') as f:
                require(take(f,9)==MAGIC+bytes([blocks]),'incorrect semantic spool certificate')
                fields=[(take(f,1)[0],unpack('>Q',take(f,8))[0]) for _ in range(blocks)];offset=f.tell()
                require(offset+sum(n for _,n in fields)==Path(path).stat().st_size,'incorrect reorder file size')
            for z,n in fields:
                require(z in (0,1),'invalid reorder compression')
                f=self.stack.enter_context(Path(path).open('rb'));f.seek(offset);offset+=n
                raw=Slice(f,n)
                stream=self.stack.enter_context(zstandard.ZstdDecompressor(max_window_size=1<<20).stream_reader(raw)) if z else raw
                self.fds.append(stream)
        except BaseException:
            self.stack.close();raise

    def close(self):self.stack.close()
