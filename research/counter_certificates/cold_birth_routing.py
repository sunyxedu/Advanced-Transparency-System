"""Bounded cold block transfers for the linear-bit monotone-birth routing transcript.

Select samples w occurrences. Either their physical span is at most w² bits,
which the reader can scan, or their exact coordinates are retained. Matching
parentheses use only cross-block pioneers and the source and destination
w-bit blocks. A DFUDS companion reduces ordinal child selection to these same
primitives. All assistance used by the reader resides in the serialized file.
"""

from struct import Struct
from succinct_birth_routing import NAMES,Router,check,packbits

MAGIC=b'SBCOLD01'
STRINGS=(*NAMES,'dfuds')
R,Z,O,P=1,2,4,8
FEATURES=(R|Z|O,0,Z|O,R|O|P,R,R|O,Z,0,Z,Z,R|O,R|O,R,R,R|Z|P)
MAIN=Struct('>8sB'+'Q'*(len(STRINGS)+1));VECTOR=Struct('>QBQQQQ')


def little(x,w):return x.to_bytes(w,'little')


def value(x):return int.from_bytes(x,'little')


def splitters(seq,w):
    stack=[];matches={}
    for i,bit in enumerate(seq):
        if bit:stack.append(i)
        else:
            check(stack,'unbalanced close');at=stack.pop()
            if at//w!=i//w:matches[at]=i//w
    check(not stack,'unbalanced open')
    blocks=(len(seq)+w-1)//w;groups=[];dest=[]
    for b in range(blocks):
        previous=None;mask=0;prior=len(dest)
        for j in range(min(w,len(seq)-b*w)):
            d=matches.get(b*w+j)
            if d is None:continue
            check(previous is None or d<=previous,'crossing far parentheses')
            if d!=previous:mask|=1<<j;dest.append(d);previous=d
        groups.append((prior,mask))
    check(len(dest)<=max(0,2*blocks-3),'too many distinct non-crossing block pairs')
    return groups,dest


def encode_vector(seq,features,w):
    n=len(seq);raw=packbits(seq);width=max(1,((n+w*w+1).bit_length()+7)//8);blocks=(n+w-1)//w
    counts=[0,0];samples=bytearray();parts=[raw]
    for b in range(blocks):
        if features&R:samples.extend(little(counts[1],width))
        ones=sum(seq[b*w:min(n,(b+1)*w)]);counts[1]+=ones;counts[0]+=min(w,n-b*w)-ones
    parts.append(samples);longs=[0,0]
    for target,flag in ((0,Z),(1,O)):
        if not features&flag:continue
        points=[i for i,x in enumerate(seq) if x==target];descriptor=bytearray();long=bytearray()
        for j in range(0,len(points),w):
            group=points[j:j+w];span=group[-1]-group[0]+1
            descriptor.extend(little(group[0],width))
            if span>w*w:
                descriptor.extend(little(w*w+1+longs[target],width))
                for i in group:long.extend(little(i,width))
                longs[target]+=len(group)
            else:descriptor.extend(little(span,width))
        parts.extend((descriptor,long))
    destinations=[]
    if features&P:
        samples,destinations=splitters(seq,w);pioneers=bytearray()
        for prior,mask in samples:pioneers.extend(little(prior,width)+little(mask,w//8))
        parts.extend((pioneers,b''.join(little(d,width) for d in destinations)))
    return b''.join((VECTOR.pack(n,features,counts[1],*longs,len(destinations)),*parts))


def compile_wire(raw):
    ref=Router(raw);length=sum(b.n for b in ref.v.values())
    w=1<<max(3,(max(1,length.bit_length())-1).bit_length())
    check(w<=64,'unsupported address width');dfs=ref.forest;nodes=len(dfs.child);roots=set(range(nodes))
    for children in dfs.child:roots.difference_update(children)
    # One super-root makes preorder indices independent of the number of
    # separate chains. Original forest node i becomes DFUDS node i+1.
    df=bytearray([1]);df.extend(b'\1'*len(roots));df.append(0)
    for children in dfs.child:df.extend(b'\1'*len(children));df.append(0)
    parts=[];offsets=[MAIN.size]
    for name,flags in zip(STRINGS,FEATURES,strict=True):
        seq=df if name=='dfuds' else bytearray(ref.v[name].at(i) for i in range(ref.v[name].n))
        part=encode_vector(seq,flags,w);parts.append(part);offsets.append(offsets[-1]+len(part))
    return MAIN.pack(MAGIC,w,*offsets)+b''.join(parts)


class ColdBits:
    def __init__(self,read,w,offset,end):
        self.read=read;self.w=w
        self.n,self.features,self.ones,long0,long1,self.pioneers=VECTOR.unpack(self.get(offset,VECTOR.size))
        check(self.ones<=self.n and not self.features&~15,'invalid cold vector')
        self.width=max(1,((self.n+w*w+1).bit_length()+7)//8);self.blocks=(self.n+w-1)//w
        self.raw=offset+VECTOR.size;self.samples=self.raw+(self.n+7)//8
        p=self.samples+(self.blocks*self.width if self.features&R else 0);self.sel=[]
        for count,flag,long_n in ((self.n-self.ones,Z,long0),(self.ones,O,long1)):
            if not self.features&flag:self.sel.append(None);check(long_n==0,'unrequested select table included');continue
            groups=(count+w-1)//w;absolute=p+groups*2*self.width;self.sel.append((p,absolute));p=absolute+long_n*self.width
        self.cross=p;self.target=p+self.blocks*(self.width+w//8) if self.features&P else p
        check((self.features&P or not self.pioneers) and self.target+self.width*self.pioneers==end,'incorrect cold vector length')

    def get(self,off,n):
        data=self.read(off,n);check(len(data)==n,'incomplete cold routing data');return data

    def number(self,off):return value(self.get(off,self.width))

    def at(self,i):
        check(0<=i<self.n,'bit outside cold vector');return self.get(self.raw+i//8,1)[0]>>(i%8)&1

    def bits(self,start,count):
        check(0<=start<=start+count<=self.n,'word outside bit vector')
        shift=start%8;return (value(self.get(self.raw+start//8,(shift+count+7)//8))>>shift)&((1<<count)-1)

    def rank(self,i):
        check(self.features&R and 0<=i<=self.n,'unavailable cold rank')
        if i==0:return 0
        b=(i-1)//self.w;start=b*self.w
        return self.number(self.samples+b*self.width)+self.bits(start,i-start).bit_count()

    def select(self,bit,k):
        check(bit in (0,1) and self.sel[bit] is not None and 0<=k<(self.ones if bit else self.n-self.ones),'unsupported cold select')
        block,inside=divmod(k,self.w);d,a=self.sel[bit];raw=self.get(d+2*self.width*block,2*self.width)
        first=value(raw[:self.width]);span=value(raw[self.width:]);check(first<self.n and span,'invalid select group')
        if span>self.w*self.w:
            pos=self.number(a+(span-self.w*self.w-1+inside)*self.width);check(first<=pos<self.n,'bad long select');return pos
        check(first+span<=self.n,'invalid short select group');shift=first%8;data=self.get(self.raw+first//8,(shift+span+7)//8)
        for off in range(0,len(data),self.w//8):
            amount=min(self.w,shift+span-8*off);mask=(1<<amount)-1
            if not off:mask&=~((1<<shift)-1)
            v=value(data[off:off+self.w//8]);v=(v if bit else ~v)&mask;count=v.bit_count()
            if inside<count:
                for _ in range(inside):v&=v-1
                return first-shift+off*8+(v&-v).bit_length()-1
            inside-=count
        raise ValueError('bad short select contents')

    def match(self,i):
        check(self.features&P and 0<=i<self.n,'missing close index');w=self.w;b,j=divmod(i,w);start=b*w;n=min(w,self.n-start)
        v=self.bits(start,n);check((v>>j)&1,'expected opening parenthesis');balance=0
        for k in range(j,n):
            balance+=1 if v>>k&1 else -1
            if not balance:return start+k
        stride=self.width+w//8;rec=self.get(self.cross+b*stride,stride);prior=value(rec[:self.width]);mask=value(rec[self.width:])&((1<<(j+1))-1)
        check(mask,'unindexed crossing');ordinal=prior+mask.bit_count()-1;check(ordinal<self.pioneers,'invalid pioneer rank')
        target=self.number(self.target+ordinal*self.width);check(b<target<self.blocks,'invalid pioneer target');other=target*w
        goal=2*self.rank(i)-i;balance=2*self.rank(other)-other;size=min(w,self.n-other);v=self.bits(other,size)
        for k in range(size):
            balance+=1 if v>>k&1 else -1
            if balance==goal:return other+k
        raise ValueError('bad pioneer block')


class ColdForest:
    def __init__(self,bp,df):self.bp=bp;self.df=df

    def closing(self,x):return self.bp.match(self.bp.select(1,x))

    def subtree_size(self,x):return self.bp.rank(self.closing(x)+1)-x

    def from_right(self,x,f):
        # Preorder node x+1 has one opening bit per child in reverse child
        # order. Its matched close is immediately before that child's code.
        start=self.df.select(0,x)+1;end=self.df.select(0,x+1);check(1<=f<=end-start,'invalid child order')
        stop=self.df.match(start+f-1)+1
        return stop-self.df.rank(stop)-1


class ColdRouter(Router):
    def __init__(self,read,offset=0):
        data=read(offset,MAIN.size);check(len(data)==MAIN.size,'truncated cold history header');magic,w,*values=MAIN.unpack(data)
        check(magic==MAGIC and w in (8,16,32,64) and values[0]==MAIN.size and all(a<=b for a,b in zip(values,values[1:])),'invalid cold history directory')
        self.v={k:ColdBits(read,w,offset+a,offset+b) for k,a,b in zip(STRINGS,values[:-1],values[1:],strict=True)}
        check(all(self.v[k].features==f for k,f in zip(STRINGS,FEATURES,strict=True)),'incompatible cold navigation indexes')
        self.forest=ColdForest(self.v['forest'],self.v['dfuds']);self.F=self.v['pref_right'].n;self.R=self.v['occupied'].n;self.size=values[-1];self.word=w

    @classmethod
    def from_wire(cls,raw):
        view=memoryview(raw);r=cls(lambda i,n:view[i:i+n]);check(r.size==len(view),'inconsistent cold routing length');return r
