"""Exact 2–4 region local physical hash tariffs with intrinsic, publicly evaluable address tests."""

from bisect import bisect_left
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from struct import pack

from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Test:
    kind:int                 # 0 ordinary bit, 1 absolute two-bit digit, 2 depth-pair local slot dispatcher
    bit:int
    left:int=-1
    right:int=-1
    masks:tuple=()

    @property
    def arity(self):return 2 if self.kind==0 else len(self.masks)

    def wire(self):
        if self.kind==0:return b'\0'+varint(self.bit)
        if self.kind==1:return b'\1'+varint(self.bit)+bytes([sum(self.masks)])
        return b'\2'+varint(self.bit)+varint(self.left+1)+varint(self.right+1)+bytes([len(self.masks),*self.masks])

    @classmethod
    def prefix(cls,r,width):
        tag=take(r,1)[0];bit=natural(r);require(bit<width,'out-of-range public discriminator')
        if not tag:return cls(0,bit)
        if tag==1:
            require(bit%2==0 and bit+1<width,'incorrect public digit')
            m=take(r,1)[0];require(m<16 and m.bit_count()>=2,'incorrect populated digit')
            return cls(1,bit,masks=tuple(1<<j for j in range(4) if m>>j&1))
        require(tag==2,'invalid slot instruction');a=natural(r)-1;b=natural(r)-1
        require(all(v==-1 or bit<v<width for v in (a,b)),'invalid nested feature tests')
        n=take(r,1)[0];require(2<=n<=4,'invalid local child count');mm=tuple(take(r,n))
        allowed=5|(2 if a>=0 else 0)|(8 if b>=0 else 0);seen=0
        for m in mm:
            require(m and not m&~allowed and not m&seen,'overlapping or impossible physical slot masks');seen|=m
        require(mm==tuple(sorted(mm,key=lambda m:m&-m)),'noncanonical physical child order')
        return cls(2,bit,a,b,mm)

    def choose(self,layout,address):
        side=layout.side(address,self.bit)
        if self.kind==0:return side
        if self.kind==1:slot=2*side+layout.side(address,self.bit+1)
        else:
            lower=self.right if side else self.left
            slot=2*side+(layout.side(address,lower) if lower>=0 else 0)
        return next((i for i,m in enumerate(self.masks) if m&(1<<slot)),-1)

    def digest(self,layout,children):
        require(len(children)==self.arity,'different physical child count')
        if self.kind==0:return layout.fork(self.bit,*children)
        if self.kind==1:
            header=b'QFdigit1'+pack('>HHB',layout.prefix,self.bit,sum(self.masks))
        else:
            header=b'QFslots1'+pack('>HHHHB',layout.prefix,self.bit,self.left+1,self.right+1,self.arity)+bytes(self.masks)
        return sha256(header+b''.join(children)).digest()


def ordinary_or_slots(rule,children):
    """Use an original binary bit only when it separates the physical slot sets without relying on unseen names."""
    masks=tuple(m for m,_ in children)
    if len(masks)==2:
        candidates=(rule.bit,rule.bit+1) if rule.kind==1 else (rule.bit,rule.left,rule.right)
        for bit in candidates:
            if bit<0:continue
            seen=[]
            for m in masks:
                values=set()
                for k in range(4):
                    if not m>>k&1:continue
                    if bit==rule.bit:values.add(k//2)
                    elif rule.kind==1 or bit==(rule.left if k<2 else rule.right):values.add(k%2)
                    else:values.add(-1)
                seen.append(values)
            if seen==[{0},{1}] or seen==[{1},{0}]:
                order=children if seen[0]=={0} else tuple(reversed(children))
                return Test(0,bit),tuple(v for _,v in order)
    if rule.kind==1 and any(m.bit_count()!=1 for m in masks):
        rule=Test(2,rule.bit,rule.bit+1,rule.bit+1)
    return Test(rule.kind,rule.bit,rule.left,rule.right,masks),tuple(v for _,v in children)


@lru_cache(maxsize=None)
def partitions(mask):
    """All unordered proper set partitions, each block ordered by its lowest physical slot."""
    first=mask&-mask
    if first==mask:return ()
    result=[]
    def grow(left,blocks):
        if not left:
            if len(blocks)>=2:result.append(tuple(blocks))
            return
        atom=left&-left
        for i in range(len(blocks)):
            nxt=list(blocks);nxt[i]|=atom;grow(left^atom,nxt)
        grow(left^atom,[*blocks,atom])
    grow(mask^first,[first]);return tuple(result)


@dataclass(slots=True)
class Plan:
    mask:int
    cost:int
    proof:int
    children:tuple=()


def local_plan(activity,births,mode):
    """Exact SHA blocks in a fixed tile, including two/three/four active children and unary suppression by date."""
    full=sum(1<<k for k in activity);best={};dates={};born={}
    for subset in range(1,16):
        if subset&~full:continue
        k=subset.bit_length()-1;rest=subset^(1<<k)
        dates[subset]=activity[k] | dates.get(rest,0);born[subset]=min(births[k],born.get(rest,births[k]))
        if not rest:
            best[subset]=Plan(subset,0,0);continue
        options=partitions(subset)
        if mode=='binary':options=[p for p in options if len(p)==2]
        if mode=='flat':options=[tuple(1<<k for k in range(4) if subset>>k&1)]
        def score(p):
            starts=sorted(born[m] for m in p);changed=dates[subset]
            cost=2*(changed>>starts[1]).bit_count()
            if len(p)==4:cost+=(changed>>starts[3]).bit_count()
            kids=tuple(best[m] for m in p)
            return (cost+sum(x.cost for x in kids),len(p)-1+max(x.proof for x in kids),p)
        value,worst,p=min(map(score,options))
        best[subset]=Plan(subset,value,worst,tuple(best[m] for m in p))
    return best[full]


def shape(coordinates,width):
    """Compressed intrinsic binary hierarchy on fixed numeric addresses."""
    keys=sorted(coordinates,key=coordinates.__getitem__);x=[coordinates[k] for k in keys];todo=[(0,len(keys),-1)] if keys else []
    parts=[]
    while todo:
        lo,hi,join=todo.pop()
        if join>=0:
            b=parts.pop();a=parts.pop();parts.append((join,a,b));continue
        if hi-lo==1:parts.append(keys[lo]);continue
        bit=(x[lo]^x[hi-1]).bit_length()-1
        require(bit>=0,'colliding complete original coordinates');mid=bisect_left(x,((x[lo]>>bit)|1)<<bit,lo,hi)
        todo.extend(((lo,hi,width-1-bit),(mid,hi,-1),(lo,mid,-1)))
    return parts[0] if parts else None
