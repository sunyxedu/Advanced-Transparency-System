"""Keep both the unlimited historical age bound and a balanced worst-current proof, with one native copy per birth."""

from dataclasses import dataclass
from functools import lru_cache

from age_biased_catalogue import Head
from omega_age_catalogue import omega_length,omega_geometry,OmegaCatalogue
from packed_digit_runs import require
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@lru_cache(maxsize=128)
def eligible(level):
    """Count chronological IDs whose omega point budget is strictly below level."""
    if level<=1:return 0
    t=0
    while omega_length(1<<t)<level:t+=1
    return 3*((1<<t)-1)+1


def boundary(n):
    require(uint(n),'invalid current certificate count')
    if not n:return 0
    j=n.bit_length()-1
    return min(eligible(j),eligible(j-1)+n-(1<<j))


def absolute_split(i,j):
    bit=(i^(j-1)).bit_length()-1
    return ((i>>bit)+1)<<bit


class Geometry:
    def __init__(self,n):
        self.count=n
        self.middle=boundary(n)
        self.prefix=omega_geometry(self.middle)

    def split(self,a,b):
        require(0<=a<a+1<b<=self.count,'invalid hybrid split')
        if a<self.middle<b:return self.middle
        if b<=self.middle:return self.prefix.split(a,b)
        return absolute_split(a,b)


@lru_cache(maxsize=512)
def capped_geometry(n):return Geometry(n)


@dataclass(slots=True)
class Part:
    count:int
    value:bytes
    left:object=None
    right:object=None


class Suffix:
    def __init__(self):
        self.start=0
        self.root=None
        self.joins=0

    def parent(self,a,b):
        self.joins+=1
        return Part(a.count+b.count,branch(a.count,a.value,b.count,b.value),a,b)

    def push(self,i,h):
        require(i==self.start+(self.root.count if self.root else 0),'nonconsecutive suffix push')
        leaf=Part(1,h)
        def grow(start,node):
            if not node:return leaf
            mid=absolute_split(start,i+1)
            if mid==i:return self.parent(node,leaf)
            require(mid==start+node.left.count,'invalid original suffix split')
            return self.parent(node.left,grow(mid,node.right))
        self.root=grow(self.start,self.root)

    def pop(self):
        def drop(node):
            if node.count==1:return None
            if node.left.count==1:return node.right
            return self.parent(drop(node.left),node.right)
        self.root=drop(self.root);self.start+=1

    def rewrite(self,i,h):
        def update(a,node):
            if node.count==1:
                require(i==a,'wrong suffix id')
                return Part(1,h)
            m=a+node.left.count
            if i<m:return self.parent(update(a,node.left),node.right)
            return self.parent(node.left,update(m,node.right))
        self.root=update(self.start,self.root)


class CappedCatalogue:
    def __init__(self):
        self.prefix=OmegaCatalogue()
        self.suffix=Suffix()
        self.items=[]
        self.head=None

    def publish(self,size,append=(),rewrite=()):
        require(uint(size) and (self.head is None or self.head.size<size),'invalid hybrid publication')
        old=len(self.items);start=boundary(old);extra=tuple(append);patch=dict(rewrite)
        require(all(digest(v) for v in extra) and all(uint(i) and i<old and digest(v) for i,v in patch.items()),'invalid mutations')
        self.items.extend(extra)
        for i,v in patch.items():self.items[i]=v
        n=len(self.items);stop=boundary(n)
        require(n>0 and start<=stop<=start+len(extra),'excess birth transfers')
        if self.head is None and size==0:
            self.prefix=OmegaCatalogue(self.items[:stop],source_size=0)
        else:
            self.prefix.publish(size,self.items[start:stop],rewrite=((i,v) for i,v in patch.items() if i<start))
        self.suffix.joins=0
        for _ in range(start,min(stop,old)):self.suffix.pop()
        if old<stop:self.suffix.start=stop
        for i,v in patch.items():
            if i>=stop:self.suffix.rewrite(i,v)
        for i in range(max(stop,old),n):self.suffix.push(i,self.items[i])
        left=self.prefix.root;right=self.suffix.root
        root=branch(left.count,left.value,right.count,right.value) if left and right else (left or right).value
        self.head=Head(size,n,root)
        self.work=dict(moved=stop-start,suffix_joins=self.suffix.joins+int(bool(left and right)),
                       prefix_joins=self.prefix.last_work.get('perfect_joins',0)+self.prefix.last_work.get('tail_joins',0))
        return self.head
