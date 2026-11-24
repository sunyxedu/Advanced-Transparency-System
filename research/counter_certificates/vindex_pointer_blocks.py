"""Generic block frame-of-reference and linear-predicted VIndex child IDs, with bounded random access."""

from io import BytesIO
from struct import Struct

from ct_semantic_index import varint
from native_reorder_tape import natural
from packed_digit_runs import require


HEAD=Struct('>8sQQHBB')
MAGIC=b'VDaddr01'


def _pack(values,width):
    out=bytearray()
    buf=used=0
    for value in values:
        buf|=value<<used
        used+=width
        while used>=8:
            out.append(buf&255)
            buf>>=8
            used-=8
    if used:
        out.append(buf)
    return bytes(out)


def _mode(values):
    options=[]
    for mode in (0,1,2):
        raw=[v-(i if mode==2 else 0) for i,v in enumerate(values)]
        base=min(raw) if mode else 0
        width=(max(raw)-base).bit_length()
        header=varint(width*3+mode)
        if mode:
            z=2*base if base>=0 else -2*base-1
            if z>=1<<64:
                continue
            header+=varint(z)
        options.append((len(header)*8+len(values)*width,mode,width,header,[v-base for v in raw]))
    return min(options,key=lambda x:(x[0],x[1]))


def encode(pairs,total,capacity):
    require(1<=capacity<1<<16 and 0<=len(pairs)<=total<1<<64,'invalid direct block capacity or extent')
    offsets=[]
    content=bytearray()
    for start in range(0,len(pairs),capacity):
        group=pairs[start:start+capacity]
        a,b=(_mode([x[c] for x in group]) for c in (0,1))
        offsets.append(len(content))
        content.extend(a[3]+b[3])
        content.extend(_pack(((x<<b[2])|y for x,y in zip(a[4],b[4],strict=True)),a[2]+b[2]))
    offsets.append(len(content))
    width=max(1,len(content).bit_length())
    max_header=2*(2+(max(1,total.bit_length())+7)//7)
    return HEAD.pack(MAGIC,len(pairs),total,capacity,width,max_header)+_pack(offsets,width)+content


class Routing:
    def __init__(self,read,at,size):
        self.read=read
        magic,self.rows,self.total,self.capacity,self.width,self.max_header=HEAD.unpack(read(at,HEAD.size))
        require(magic==MAGIC and self.width and self.capacity and self.rows<=self.total,'invalid direct block archive')
        self.index=at+HEAD.size
        count=(self.rows+self.capacity-1)//self.capacity
        self.data=self.index+((count+1)*self.width+7)//8
        self.stop=at+size
        require(self.data<=self.stop,'corrupt direct block section')

    def children(self,i):
        require(0<=i<self.rows,'absent native fork')
        group,j=divmod(i,self.capacity)
        off,k=divmod(group*self.width,8)
        octets=self.read(self.index+off,(k+2*self.width+7)//8)
        packed=int.from_bytes(octets,'little')>>k
        a=self.data+(packed&((1<<self.width)-1))
        b=self.data+((packed>>self.width)&((1<<self.width)-1))
        require(self.data<=a<=b<=self.stop,'bad VIndex direct pointer block')
        prefix=BytesIO(self.read(a,min(self.max_header,b-a)))
        parts=[]
        for _ in (0,1):
            width,mode=divmod(natural(prefix),3)
            code=natural(prefix) if mode else 0
            base=-(code//2)-1 if code&1 else code//2
            parts.append((width,base+(j if mode==2 else 0)))
        (x,xb),(y,yb)=parts
        require(x<=64 and y<=64,'invalid historical pointer width')
        at,k=divmod(j*(x+y),8)
        n=(k+x+y+7)//8
        start=a+prefix.tell()+at
        require(start+n<=b,'truncated original pointer pair')
        p=int.from_bytes(self.read(start,n),'little')>>k
        left=xb+((p>>y)&((1<<x)-1))
        right=yb+(p&((1<<y)-1))
        require(0<=left<self.total and 0<=right<self.total,'invalid native child index')
        return left,right
