"""Length-limited optimal point codes with a separate worst-age deadline for every validity certificate."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from heapq import merge

from age_biased_catalogue import budget,geometry
from packed_digit_runs import require
from validity_history import Event


@dataclass(slots=True)
class Item:
    price:int
    symbol:int
    left:object=None
    right:object=None


def optimum(frequency,limits):
    """Binary package-merge for item-specific maximum lengths, with minimum total length as a tie breaker."""
    n=len(frequency)
    require(n and n==len(limits) and all(type(f) is int and f>=0 for f in frequency)
            and all(type(l) is int and l>=0 for l in limits),'invalid code constraints')
    if n==1:return [0]
    high=max(limits)
    require(min(limits)>=1 and sum(1<<(high-l) for l in limits)<=1<<high,'infeasible code lengths')
    multiplier=n*high+1
    atoms=[Item(f*multiplier+1,i) for i,f in enumerate(frequency)]
    ordered=sorted(atoms,key=lambda x:(x.price,x.symbol))
    bundles=[]
    for level in range(high,0,-1):
        candidates=list(merge((v for v in ordered if limits[v.symbol]>=level),bundles,key=lambda v:v.price))
        if level>1:
            bundles=[Item(a.price+b.price,-1,a,b) for a,b in zip(candidates[::2],candidates[1::2])]
    require(len(candidates)>=2*n-2,'incomplete package collection')
    todo=candidates[:2*n-2]
    lengths=[0]*n
    while todo:
        obj=todo.pop()
        if obj.symbol>=0:lengths[obj.symbol]+=1
        else:todo.extend((obj.left,obj.right))
    require(all(1<=a<=b for a,b in zip(lengths,limits,strict=True)) and sum(1<<(high-l) for l in lengths)==1<<high,
            'invalid optimal prefix tree')
    return lengths


def marginals(index,raw_end,*,all_windows=True):
    """One query route at every existing key and every atom of the final complementary keyspace."""
    # In the discrete 256-bit route universe a gap can lack an interior route.
    universe=[]
    last=-1
    for k in index.keys:
        if last+1<k:universe.append(last+1)
        universe.append(k)
        last=k
    if last+1<1<<256:universe.append(last+1)
    weights=[]
    for obj in index.objects:
        if isinstance(obj,Event):
            start=obj.pos+1; routes=1
        else:
            start=obj.start
            a=bisect_right(universe,obj.low) if obj.low is not None else 0
            b=bisect_left(universe,obj.high) if obj.high is not None else len(universe)
            routes=b-a
        end=obj.until if obj.until else raw_end+1
        require(start<=end<=raw_end+1,'invalid witnessed raw lifetime')
        if all_windows:
            stamps=(end-start)*(end+start-1)//2
        else:
            stamps=end-max(1,start) if end else 0
        weights.append(routes*max(0,stamps))
    expected=(raw_end*(raw_end+1)//2 if all_windows else raw_end)*len(universe)
    require(sum(weights)==expected,'old-key/age rectangle weights do not partition the requests')
    return weights,universe


class CodeGeometry:
    """A canonical prefix tree; the public histogram suffices to recover all branch counts."""
    def __init__(self,hist):
        require(hist and len(hist)<=65 and all(type(n) is int and n>=0 for n in hist) and hist[-1]>0,
                'invalid point length histogram')
        self.count=sum(hist)
        b=len(hist)-1
        a=x=0
        self.starts=[];self.positions=[];self.steps=[]
        for l,n in enumerate(hist):
            step=1<<(b-l)
            if n:
                self.starts.append(a);self.positions.append(x);self.steps.append(step)
                a+=n;x+=n*step
        require(x==1<<b,'prefix histogram is not complete')
        self.total=x

    def coord(self,i):
        if i==self.count:return self.total
        k=bisect_right(self.starts,i)-1
        return self.positions[k]+(i-self.starts[k])*self.steps[k]

    def split(self,a,b):
        lo=self.coord(a);hi=self.coord(b)-1
        step=(lo^hi).bit_length()-1
        x=((lo>>step)+1)<<step
        group=bisect_right(self.positions,x)-1
        n,r=divmod(x-self.positions[group],self.steps[group])
        i=self.starts[group]+n
        require(not r and a<i<b,'invalid canonical point split')
        return i


def design(index,raw_end,*,extra=0,all_windows=True):
    require(type(extra) is int and extra>=0,'negative extra age budget')
    n=len(index.objects)
    weights,_=marginals(index,raw_end,all_windows=all_windows)
    slack=geometry(n).excess
    limits=[budget(i)+slack+extra for i in range(n)]
    lengths=optimum(weights,limits)
    order=sorted(range(n),key=lambda i:(lengths[i],i))
    rank=[0]*n
    for j,i in enumerate(order):rank[i]=j
    hist=[0]*(max(lengths)+1)
    for v in lengths:hist[v]+=1
    return lengths,rank,hist,weights


class Weighted:
    def __init__(self,index,raw_end,extra=0):
        from validity_history import Nodes
        self.find=index.find
        self.objects=index.objects
        self.posts=index.posts
        self.chains=index.chains
        self.lengths,self.rank,self.hist,self.weights=design(index,raw_end,extra=extra)
        self.layout=CodeGeometry(self.hist)
        leaves=[None]*len(self.objects)
        for rank,item in zip(self.rank,self.objects,strict=True):
            leaves[rank]=item.digest()
        self.tree=Nodes(leaves,self.layout)
        self.root=self.tree.root
