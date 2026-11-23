"""Fit independent literal-prefix / full-hash stops by merging disjoint Patricia subtries once."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_semantic_index import key_bytes
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,inclusion_root


def field(name,bits):
    part = name[:bits//8]
    return int.from_bytes(part,'big') << (bits-8*len(part))


class Profile:
    prefix = 65534  # independently typed experimental file, never an ordinary fixed-width profile
    def __init__(self,bits,cones):
        require(type(bits) is int and 0<=bits<=8192 and bits%8==0,'invalid literal bit capacity')
        self.literal_bits,self.bits = bits,bits+256
        self.starts,self.ends,self.lengths = [],[],[]
        for length,head in cones:
            require(type(length) is int and 0<=length<=bits and type(head) is int and 0<=head<1<<length,
                    'invalid literal stop')
            a,w = head<<(bits-length),1<<(bits-length)
            require(not self.ends or self.ends[-1]<=a,'overlapping or unordered learned regions')
            self.starts.append(a);self.ends.append(a+w);self.lengths.append(length)
        self.segments = []
        at=0
        for a,b,w in zip(self.starts,self.ends,self.lengths):
            if at<a: self.segments.append((at,a,bits))
            self.segments.append((a,b,w))
            at=b
        if at<1<<bits: self.segments.append((at,1<<bits,bits))
        self.segment_starts=[a for a,_,_ in self.segments]
        self.directory=Directory(TreeHash,True)
        for segment in self.segments:
            self.directory.append_leaf(segment_digest(bits,*segment))
        self.digest = rule_digest(bits,len(self.segments),self.directory.root())

    def encode(self):
        out = bytearray(b'MXrule01'+pack('>HI',self.literal_bits,len(self.starts)))
        for a,w in zip(self.starts,self.lengths):
            out.extend(pack('>H',w))
            out.extend((a>>(self.literal_bits-w)).to_bytes((w+7)//8,'big'))
        return bytes(out)

    @classmethod
    def read(cls,data):
        r=Reader(data)
        require(r.take(8)==b'MXrule01','wrong routing method')
        B,count=r.number(2),r.number(4)
        specs=[]
        for _ in range(count):
            width=r.number(2)
            require(width<=B,'prefix past literal capacity')
            specs.append((width,r.number((width+7)//8)))
        r.done()
        return cls(B,specs)

    def address(self,name,full_route):
        require(key_bytes(name) and type(full_route) is int and 0<=full_route<1<<256,'invalid original route')
        raw = field(name,self.literal_bits)
        i = bisect_right(self.starts,raw)-1
        beta = self.lengths[i] if i>=0 and raw<self.ends[i] else self.literal_bits
        tail = self.literal_bits-beta
        return ((raw>>tail) << (256+tail)) | (full_route<<tail)

    def side(self,address,bit):
        return (address>>(self.bits-1-bit))&1

    def fork(self,bit,left,right):
        return sha256(b'MXfork01'+pack('>H',bit)+left+right).digest()

    def checkpoint(self,root):
        return sha256(b'MXhead01'+self.digest+root).digest()

    def opening(self,name):
        x=field(name,self.literal_bits)
        i=bisect_right(self.segment_starts,x)-1
        a,b,w=self.segments[i]
        return [self.literal_bits,len(self.segments),i,a,b,w,list(inclusion_path(self.directory.at(len(self.segments)),i))]


def segment_digest(bits,a,b,w):
    require(all(type(v) is int for v in (bits,a,b,w)) and 0<=bits<=8192 and bits%8==0 and
            0<=a<b<=1<<bits and 0<=w<=bits,'invalid routing segment')
    if w<bits:
        size=1<<(bits-w)
        require(b-a==size and a%size==0,'incorrect stopped prefix cone')
    h=sha256(b'MXseg001'+pack('>HH',bits,w))
    for v in (a,b):
        # Self-delimiting canonical top prefix of each dyadic boundary; the universe sentinel fits too.
        if v==0:
            h.update(b'\x00')
        else:
            zeros=(v&-v).bit_length()-1
            sig=v>>zeros
            n=(sig.bit_length()+7)//8
            h.update(bytes([1])+pack('>HH',zeros,n)+sig.to_bytes(n,'big'))
    return h.digest()


def rule_digest(bits,count,root):
    return sha256(b'MXrules2'+pack('>HQ',bits,count)+root).digest()


class QueryLayout:
    prefix=Profile.prefix
    side=Profile.side
    fork=Profile.fork
    checkpoint=Profile.checkpoint

    def __init__(self,name,policy,opening):
        B,count,i,a,b,w,path=opening
        require(key_bytes(name) and type(path) is list,'invalid partial routing proof')
        leaf=segment_digest(B,a,b,w)
        require(a<=field(name,B)<b and rule_digest(B,count,inclusion_root(count,i,leaf,tuple(path)))==policy,
                'wrong query cone or routing authority')
        self.bits,self.literal_bits,self.digest,self.width,self.name=B+256,B,policy,w,name

    def address(self,name,full_route):
        require(name==self.name and type(full_route) is int and 0<=full_route<1<<256,'different one-name routing proof')
        tail=self.literal_bits-self.width
        return ((field(name,self.literal_bits)>>tail)<<(256+tail)) | (full_route<<tail)


class HashNode:
    __slots__ = ('bit','rep','dates','birth','cost','height','left','right')
    def __init__(self,key,dates,birth):
        self.bit,self.rep,self.dates,self.birth = -1,key,dates,birth
        self.height=self.cost=0
        self.left=self.right=None

    def update(self):
        a,b=self.left,self.right
        self.dates=a.dates|b.dates
        self.birth=min(a.birth,b.birth)
        self.cost=a.cost+b.cost+(self.dates>>max(a.birth,b.birth)).bit_count()
        self.height=1+max(a.height,b.height)
        return self


@dataclass(slots=True)
class Literal:
    group: int
    end_bit: int
    start_bit: int
    hashed: int
    hash_height: int
    lexical_charge: int
    left: object = None
    right: object = None


class Training:
    def __init__(self,names,dates,bits,*,preinstalled=False):
        require(bits>=0 and bits%8==0 and set(names)==set(dates),'invalid training labels or chronology')
        self.bits=bits
        self.visits=0

        def meld(a,b):
            self.visits+=1
            d=(a.rep^b.rep).bit_length()-1
            if d>max(a.bit,b.bit):
                if (a.rep>>d)&1: a,b=b,a
                node=HashNode(a.rep,0,0)
                node.bit,node.left,node.right=d,a,b
                return node.update()
            if a.bit<b.bit: a,b=b,a
            if a.bit>b.bit:
                if (b.rep>>a.bit)&1: a.right=meld(a.right,b)
                else: a.left=meld(a.left,b)
            else:
                require(a.bit>=0,'duplicate original hash address')
                a.left=meld(a.left,b.left)
                a.right=meld(a.right,b.right)
            return a.update()

        data=sorted((field(name,bits),k) for k,name in names.items())
        raw=[n for n,_ in data]
        pieces = []
        tasks = [(0,len(data),0,-1)] if data else []
        while tasks:
            lo,hi,start_bit,join = tasks.pop()
            rep=raw[lo]
            if join>=0:
                b,bh=pieces.pop()
                a,ah=pieces.pop()
                charge=((ah.dates|bh.dates)>>max(ah.birth,bh.birth)).bit_count()
                combined=meld(ah,bh)
                pieces.append((Literal(rep,join,start_bit,combined.cost,combined.height,charge,a,b),combined))
                continue
            differing=(rep^raw[hi-1]).bit_length()-1
            if differing<0:
                nodes=[HashNode(k,dates[k],0 if preinstalled else (dates[k]&-dates[k]).bit_length()-1)
                       for _,k in data[lo:hi]]
                require(all(v.birth>=0 for v in nodes),'unborn name without an initial state')
                while len(nodes)>1:
                    joined=[meld(nodes[i],nodes[i+1]) for i in range(0,len(nodes)-1,2)]
                    if len(nodes)%2: joined.append(nodes[-1])
                    nodes=joined
                node=nodes[0]
                pieces.append((Literal(rep,bits,start_bit,node.cost,node.height,0),node))
            else:
                stop=bits-1-differing
                middle=bisect_left(raw,((rep>>differing)|1)<<differing,lo,hi)
                tasks.extend(((lo,hi,start_bit,stop),(middle,hi,stop+1,-1),(lo,middle,stop+1,-1)))
        self.tree=pieces[0][0] if pieces else None

    def best(self,height=None):
        if self.tree is None: return Profile(self.bits,()),0,0
        choices = {}
        order = [(self.tree,0)]
        for node,depth in order:
            if node.left is not None:
                order.extend(((node.left,depth+1),(node.right,depth+1)))
        for v,d in reversed(order):
            fits = height is None or d+v.hash_height<=height
            if v.left is None:
                choices[id(v)]=(v.hashed,0,v.hash_height,False) if fits else None
                continue
            a,b=choices[id(v.left)],choices[id(v.right)]
            candidate=None
            if a is not None and b is not None:
                candidate=(a[0]+b[0]+v.lexical_charge,a[1]+b[1],1+max(a[2],b[2]),False)
            if fits:
                alt=(v.hashed,1,v.hash_height,True)
                if candidate is None or alt[:3]<candidate[:3]:
                    candidate=alt
            choices[id(v)]=candidate
        answer=choices[id(self.tree)]
        if answer is None:
            raise ValueError('no admissible profile has the requested training height')
        cones=[]
        stack=[self.tree]
        while stack:
            node=stack.pop()
            if choices[id(node)][3]:
                cones.append((node.start_bit,node.group>>(self.bits-node.start_bit)))
            elif node.left is not None:
                stack.extend((node.right,node.left))
        return Profile(self.bits,cones),answer[0],answer[2]
