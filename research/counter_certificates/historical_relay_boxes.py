"""A compact catalogue of forwarding rectangles for every old emission prefix and local row budget."""

from heapq import merge
from io import BytesIO
from math import isqrt
from secrets import randbelow

from ct_semantic_index import varint
from native_reorder_tape import FIELD,Product,natural,take
from packed_digit_runs import require
from relay_bucket_plan import chain
from remote_native_residual import parts


def packed(values,bits):
    out=bytearray();acc=used=0
    for x in values:
        require(type(x) is int and 0<=x<1<<bits,'out-of-range source handle')
        acc|=x<<used;used+=bits
        while used>=8:
            out.append(acc&255);acc>>=8;used-=8
    if used:out.append(acc)
    return bytes(out)


def handles(data,bits,count):
    require(len(data)==(bits*count+7)//8,'wrong packed receipt length')
    acc=used=at=0;mask=(1<<bits)-1
    for _ in range(count):
        while used<bits:
            acc|=data[at]<<used;at+=1;used+=8
        yield acc&mask;acc>>=bits;used-=bits
    require(acc==0,'noncanonical final handle padding')


class Catalogue:
    def __init__(self):
        self.pages={}

    def publish(self,rows,key):
        """Install one completed dyadic prefix. The source rows and serving index are separate."""
        m=len(rows)
        require(m>0 and m&(m-1)==0 and m not in self.pages,'invalid or repeated source publication')
        order=sorted(range(m),key=lambda i:key(rows[i]))
        ranks=[0]*m
        for j,i in enumerate(order):ranks[i]=j
        bits=m.bit_length()-1
        computed={}
        for lg in range(bits+1):
            w=1<<lg
            direction,_,boxes,_=chain(ranks,w)
            limit=4*(isqrt((m+w-1)//w)+1)
            boxes=boxes[:limit]
            entries=(i for a,b,c,d in boxes for i in (a,b,order[c],order[d]))
            computed[w]=(direction,len(boxes),packed(entries,bits))
        self.pages[m]=computed

    def dump(self):
        out=BytesIO();out.write(b'ILbook01');out.write(varint(len(self.pages)))
        for j,(m,page) in enumerate(sorted(self.pages.items())):
            require(m==1<<j,'nonconsecutive catalogue')
            for k in range(j+1):
                flip,n,body=page[1<<k]
                out.write(varint(2*n+int(flip)));out.write(body)
        return out.getvalue()

    @classmethod
    def load(cls,data):
        f=BytesIO(data);require(take(f,8)==b'ILbook01','incorrect rectangle catalogue')
        levels=natural(f);require(levels<=63,'unsupported source horizon')
        book=cls()
        for j in range(levels):
            page={};m=1<<j
            for k in range(j+1):
                value=natural(f);n=value//2
                require(1<=n<=m//(1<<k),'invalid forwarding rectangle count')
                page[1<<k]=(bool(value%2),n,take(f,(4*n*j+7)//8))
            book.pages[m]=page
        require(not f.read(1),'trailing catalogue data')
        return book

    def select(self,rows,capacity):
        n=len(rows)
        require(type(capacity) is int and capacity>=0,'negative relay capacity')
        if n==0:return False,0,[]
        m=1<<(n.bit_length()-1)
        if m not in self.pages:m//=2
        require(m in self.pages,'no ready historical relay publication')
        w=1<<(min(m,capacity+1).bit_length()-1)
        flip,count,body=self.pages[m][w]
        ids=iter(handles(body,m.bit_length()-1,4*count))
        boxes=[(a,b,rows[c][:-32],rows[d][:-32]) for a,b,c,d in zip(ids,ids,ids,ids,strict=True)]
        return flip,w,boxes


def rectangle_tapes(rows,order,base_key,width,boxes):
    header=BytesIO();header.write(b'ILbox001'+varint(width)+varint(len(boxes)))
    selected=set()
    for a,b,low,high in boxes:
        header.write(varint(a)+varint(b-a)+varint(len(low))+low+varint(len(high))+high)
        bottom,top=base_key(low),base_key(high);count=0
        for j in range(a,b+1):
            if bottom<=base_key(rows[j])<=top:
                selected.add(j);count+=1
                if count==width:break
        require(count==width,'incorrect catalogue projection')
    remote=BytesIO();remote.write(varint(len(rows)-len(selected)))
    for i in order:
        if i not in selected:remote.write(varint(len(rows[i]))+rows[i])
    return header.getvalue(),remote.getvalue()


class BoxRelay:
    def __init__(self,header,remote,base_key,target_key,reverse,capacity):
        self.header,self.remote=header,remote
        self.base_key,self.key,self.reverse=base_key,target_key,reverse
        require(take(header,8)==b'ILbox001','invalid rectangle source')
        self.width=natural(header);self.count=natural(header)
        require(self.width<=capacity+1 and (self.width>0 or self.count==0),'insufficient local rectangle memory')
        coin=randbelow(FIELD)
        self.seen,self.replayed=Product(coin),Product(coin)
        self.local=self.high=0;self.complete=False

    def bounds(self):
        prev=None
        for _ in range(self.count):
            a=natural(self.header);b=a+natural(self.header)
            limits=[]
            for _ in range(2):
                length=natural(self.header)
                require(length<=65545,'oversized original key bound')
                token=take(self.header,length)
                require(not parts(token)[2],'noncanonical coordinate')
                limits.append(self.base_key(token))
            bottom,top=limits
            require(bottom<=top and (prev is None or (prev[0]<a and
                    (top<prev[1] if self.reverse else prev[2]<bottom))),'invalid forwarding rectangles')
            prev=(b,bottom,top)
            yield a,b,bottom,top
        require(not self.header.read(1),'trailing rectangle bounds')

    def ordered(self,source):
        source=iter(source)
        def local():
            pos=0
            for a,b,bottom,top in self.bounds():
                slab=[]
                while pos<=b:
                    value=next(source,None)
                    require(value is not None,'rectangle beyond original emission stream')
                    if pos>=a and len(slab)<self.width and bottom<=self.base_key(value)<=top:slab.append(value)
                    else:self.seen.add(value)
                    pos+=1
                require(len(slab)==self.width,'rectangle has too few actual source emissions')
                slab.sort(key=self.key)
                self.local+=len(slab);self.high=max(self.high,len(slab))
                yield from slab
            for value in source:self.seen.add(value)
        def literals():
            for _ in range(natural(self.remote)):
                length=natural(self.remote)
                require(length<=65577,'oversized remote occurrence')
                value=take(self.remote,length)
                self.replayed.add(value);yield value
            require(not self.remote.read(1),'extra literal occurrences')
        last=None
        for value in merge(local(),literals(),key=self.key):
            k=self.key(value)
            require(last is None or last<k,'unordered combined source rows')
            last=k
            yield value
        require(self.seen.seal()==self.replayed.seal(),'different residual source multiset')
        self.complete=True

    def stats(self):
        require(self.complete,'incomplete rectangle audit')
        return dict(boxes=self.count,width=self.width,relayed=self.local,resupplied=self.replayed.count,
                    peak_slab_rows=self.high)
