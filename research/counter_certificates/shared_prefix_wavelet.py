"""One static chronological routing index for the sorted occurrence ranks of all earlier raw prefixes."""

from bisect import bisect_left
from itertools import chain, repeat
from struct import pack, unpack

from packed_digit_runs import require

BLOCK_BYTES = 32


def packed(bits):
    data=bytearray()
    for i, v in enumerate(bits):
        if i%8 == 0:
            data.append(0)
        if v:
            data[-1] |= 1 << (i%8)
    return bytes(data)


class Plane:
    def __init__(self, n, data):
        require(len(data)==(n+7)//8 and (not n%8 or data[-1] < 1<<(n%8)),'noncanonical packed plane')
        self.n,self.data=n,data
        self.prefix=[0]
        for i in range(0,len(data),BLOCK_BYTES):
            self.prefix.append(self.prefix[-1]+int.from_bytes(data[i:i+BLOCK_BYTES],'little').bit_count())
        self.zeros=n-self.prefix[-1]

    def one(self,i):
        return (self.data[i//8]>>(i%8))&1

    def rank(self,i):
        require(0<=i<=self.n,'out-of-range rank')
        block,offset=divmod(i,8*BLOCK_BYTES)
        start=block*BLOCK_BYTES
        value=int.from_bytes(self.data[start:start+(offset+7)//8],'little')
        return self.prefix[block]+(value&((1<<offset)-1)).bit_count()

    def select(self,bit,j):
        require(bit in (0,1) and 0<=j<(self.n-self.zeros if bit else self.zeros),'out-of-range select')
        low,high=0,len(self.prefix)-1
        block_bits=8*BLOCK_BYTES
        while high-low>1:
            mid=(low+high)//2
            before=self.prefix[mid] if bit else mid*block_bits-self.prefix[mid]
            if before<=j:
                low=mid
            else:
                high=mid
        before=self.prefix[low] if bit else low*block_bits-self.prefix[low]
        offset=j-before
        start=low*BLOCK_BYTES
        chunk=self.data[start:start+BLOCK_BYTES]
        for i,b in enumerate(chunk):
            value=b if bit else 255^b
            count=value.bit_count()
            if offset<count:
                for _ in range(offset):
                    value &= value-1
                return (start+i)*8+(value&-value).bit_length()-1
            offset-=count
        raise ValueError('inconsistent select directory')


class Routing:
    def __init__(self, wire):
        require(type(wire) is bytes and len(wire)>=32 and wire[:8]==b'BWroute1','invalid routing file')
        self.n,self.events,count=unpack('>QQQ',wire[8:32])
        width=(count-1).bit_length() if count else 0
        pbytes=(self.events+7)//8
        boundary=(self.n+self.events+7)//8
        require((count==0)==(self.events==0) and count<=self.events and
                len(wire)==32+32*count+boundary+pbytes*width,'incorrect routing extent')
        at=32
        self.keys=tuple(int.from_bytes(wire[i:i+32],'big') for i in range(at,at+32*count,32))
        require(all(a<b for a,b in zip(self.keys,self.keys[1:])),'invalid route dictionary')
        at+=32*count
        self.delimiter=Plane(self.n+self.events,wire[at:at+boundary])
        require(self.delimiter.zeros==self.n and (not self.n or self.delimiter.one(self.delimiter.n-1)==0),
                'incorrect raw-record boundaries')
        at+=boundary
        self.planes=[]
        for _ in range(width):
            self.planes.append(Plane(self.events,wire[at:at+pbytes]))
            at+=pbytes

    @staticmethod
    def build(raw_routes):
        raw_routes=[tuple(sorted(set(row))) for row in raw_routes]
        keys=sorted({k for row in raw_routes for k in row})
        require(all(type(k) is int and 0<=k<1<<256 for k in keys),'invalid original route')
        classes={k:i for i,k in enumerate(keys)}
        values=[classes[k] for row in raw_routes for k in row]
        out=bytearray(b'BWroute1'+pack('>QQQ',len(raw_routes),len(values),len(keys)))
        out.extend(b''.join(k.to_bytes(32,'big') for k in keys))
        out.extend(packed(bit for row in raw_routes for bit in chain(repeat(1,len(row)),(0,))))
        for j in reversed(range((len(keys)-1).bit_length() if keys else 0)):
            bits=[(k>>j)&1 for k in values]
            out.extend(packed(bits))
            values=[k for k,b in zip(values,bits) if not b]+[k for k,b in zip(values,bits) if b]
        return bytes(out)

    def event_count(self, endpoint):
        require(type(endpoint) is int and 0<=endpoint<=self.n,'invalid raw cutoff')
        return self.delimiter.select(0,endpoint-1)+1-endpoint if endpoint else 0

    def select_event(self, endpoint, rank):
        """Historical sorted ordinal -> (routed key, chronological event ordinal, raw position)."""
        lo,hi=0,self.event_count(endpoint)
        require(type(rank) is int and 0<=rank<hi,'unavailable old sorted rank')
        path=[]
        key=0
        for p in self.planes:
            x,y=p.rank(lo),p.rank(hi)
            zero=(hi-y)-(lo-x)
            bit=rank>=zero
            path.append(bit)
            key=2*key+bit
            if bit:
                lo,hi=p.zeros+x,p.zeros+y
                rank-=zero
            else:
                lo,hi=lo-x,hi-y
        i=lo+rank
        for p,b in zip(reversed(self.planes),reversed(path)):
            i=p.select(b,i-p.zeros if b else i)
        require(key<len(self.keys),'invalid wavelet code')
        return self.keys[key],i,self.delimiter.select(1,i)-i

    def sorted_rank(self,endpoint,event):
        """Chronological event ordinal -> historical sorted ordinal."""
        lo,hi=0,self.event_count(endpoint)
        require(type(event) is int and 0<=event<hi,'event after old raw cut')
        less=0
        for p in self.planes:
            x,y,a=p.rank(lo),p.rank(hi),p.rank(event)
            if p.one(event):
                less+=(hi-y)-(lo-x)
                lo,hi,event=p.zeros+x,p.zeros+y,p.zeros+a
            else:
                lo,hi,event=lo-x,hi-y,event-a
        return less+event-lo

    def _sum(self,prefix,number):
        lo,hi=0,prefix
        less=0
        for j,p in enumerate(self.planes):
            a,b=p.rank(lo),p.rank(hi)
            if (number>>(len(self.planes)-1-j))&1:
                less+=(hi-b)-(lo-a)
                lo,hi=p.zeros+a,p.zeros+b
            else:
                lo,hi=lo-a,hi-b
        return less,hi-lo

    def lower_bound(self,endpoint,key,raw_position):
        count=self.event_count(endpoint)
        rank=bisect_left(self.keys,key)
        if rank==len(self.keys):
            return count
        less,_=self._sum(count,rank)
        if self.keys[rank]!=key:
            return less
        _,equal=self._sum(self.event_count(min(endpoint,max(0,raw_position))),rank)
        return less+equal
