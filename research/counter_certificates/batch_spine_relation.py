"""Two stable, possibly overlapping child streams for the historical (release,slot) relation."""

from bisect import bisect_left
from functools import lru_cache
from struct import Struct

from backward_radix_nav_posts import Samples,select_bit
from backward_radix_nav_wire import bytes_for,integer,suffix_values
from packed_digit_runs import require


MAGIC=b"SpRel001"
HEAD=Struct(">8sBBBQQ")


def block_width(w):return 8*((4*w+7)//8)


def eligible(nav):
    w,m=nav.geometry.width,nav.geometry.exponent
    return nav.height<=m*(1<<max(1,((w-1).bit_length()+m-1)//m))


def cardinalities(nav):
    for z in reversed(range(nav.height)):
        yield nav.count if z+1==nav.height else sum(nav.counts[z+1])


def estimate(nav):
    step=block_width(nav.geometry.width)
    return HEAD.size+sum(8+2*((n+7)//8+((n+step-1)//step+1)*bytes_for(n)) for n in cardinalities(nav))


def children(post):
    yield from range(1,post.identity+1)
    yield from suffix_values(post)


def add_plane(f,plane,n,step):
    size=(n+step-1)//step
    width=bytes_for(n)
    value=0
    f.write(integer(0,width))
    for i in range(size):
        a=i*step//8
        value+=int.from_bytes(plane[a:a+step//8],"little").bit_count()
        f.write(integer(value,width))
    f.write(plane)
    return value


def write(nav,path):
    order=[0]
    total=0
    step=block_width(nav.geometry.width)
    with path.open("wb") as f:
        f.write(HEAD.pack(MAGIC,nav.geometry.profile,nav.geometry.exponent,nav.geometry.width,nav.count,nav.slots))
        for z,n in zip(reversed(range(nav.height)),cardinalities(nav),strict=True):
            planes=[bytearray((n+7)//8),bytearray((n+7)//8)]
            new=[[],[]]
            offset=0
            for p in order:
                ticks=nav.count if z+1==nav.height else nav.counts[z+1][p]
                for side in (0,1):
                    c=2*p+side
                    if c>=len(nav.lists[z,z+1]):continue
                    post=nav.lists[z,z+1][c]
                    for x in children(post):
                        at=offset+x-1
                        planes[side][at//8]|=1<<(at%8)
                    new[side].append(c)
                offset+=ticks
            require(offset==n,"different number of active parents")
            f.write(n.to_bytes(8,"big"))
            for plane in planes:add_plane(f,plane,n,step)
            order=new[0]+new[1]
            total+=n
    return dict(codec="binary-relation",file_bytes=path.stat().st_size,nonempty_parent_visits=total,
                binary_heights=nav.height,block_bits=step)


class Plane:
    def __init__(self,source,offset,n,step,width,indexed):
        self.source=source;self.n=n;self.step=step;self.width=width;self.a=bytes_for(n)
        self.blocks=(n+step-1)//step
        self.start=offset;self.data=offset+self.a*(self.blocks+1)
        self.end=self.data+(n+7)//8
        self.totals=None
        self.samples=None
        if indexed:
            data=source.read(offset,self.data-offset)
            self.totals=[int.from_bytes(data[i:i+self.a],"little") for i in range(0,len(data),self.a)]
            if self.blocks>=width:
                self.samples=Samples(max(width,n.bit_length()))
                for i in range(width,self.blocks+1,width):self.samples.append(self.totals[i])
        self.total=self.counter(self.blocks)
        require(self.counter(0)==0 and self.total<=n,"invalid historical rank samples")

    def counter(self,i):
        return self.totals[i] if self.totals is not None else self.source.number(self.start+self.a*i,self.a)

    def read_block(self,i):
        a=self.data+i*self.step//8
        return self.source.number(a,min(self.step//8,self.end-a))

    def rank(self,stop):
        require(0<=stop<=self.n,"historical rank out of range")
        if stop==self.n:return self.total
        i,low=divmod(stop,self.step)
        return self.counter(i)+(self.cache(self,i)&((1<<low)-1)).bit_count()

    def select(self,rank):
        require(1<=rank<=self.total,"historical select out of range")
        left=self.samples.rank(rank-1)*self.width if self.samples else 0
        right=min(self.blocks,left+self.width) if self.samples else self.blocks
        if self.totals is not None:
            i=bisect_left(self.totals,rank,left+1,right+1)-1
        else:
            while right-left>1:
                mid=(left+right)//2
                if self.counter(mid)<rank:left=mid
                else:right=mid
            i=left
        return i*self.step+select_bit(self.cache(self,i),rank-self.counter(i)-1)+1


class Matrix:
    def __init__(self,source,indexed,cache_lists):
        self.source=source
        tag,self.profile,self.exponent,self.width,self.count,self.slots=HEAD.unpack(source.read(0,HEAD.size))
        require(tag==MAGIC and 2<=self.width<=64 and 1<=self.profile<=64 and 1<=self.exponent<=64
                and max(self.count,self.slots)<1<<self.width,"invalid historical relation")
        self.height=max(0,self.slots-1).bit_length();self.planes=[]
        off=HEAD.size;expected=self.count
        for depth in range(self.height):
            n=int.from_bytes(source.read(off,8),"big");off+=8
            require(n==expected,"unrelated relation levels")
            pair=[]
            for _ in range(2):
                p=Plane(source,off,n,block_width(self.width),self.width,indexed)
                pair.append(p);off=p.end
            self.planes.append(tuple(pair))
            expected=sum(p.total for p in pair)
        require(off==source.size,"extra relation data")
        self.blocks=lru_cache(maxsize=cache_lists)(Plane.read_block)
        for pair in self.planes:
            for plane in pair:
                plane.cache=self.blocks

    def previous(self,ordinal,z,prefix):
        if z>=self.height:return 0 if prefix else ordinal
        depth=self.height-z
        if prefix.bit_length()>depth or not ordinal:return 0
        low=0;high=ordinal;path=[]
        for i in range(depth):
            side=(prefix>>(depth-1-i))&1
            left,right=self.planes[i]
            plane=right if side else left
            off=left.total if side else 0
            low,high=off+plane.rank(low),off+plane.rank(high)
            if low==high:return 0
            path.append((plane,off))
        for plane,off in reversed(path):high=plane.select(high-off)
        return high

    def close(self):
        self.blocks.cache_clear()
        self.source.close()
