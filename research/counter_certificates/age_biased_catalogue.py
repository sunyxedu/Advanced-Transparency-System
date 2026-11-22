"""Exact minimax historical point budgets over native leaves in chronological certificate birth order."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from functools import lru_cache

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from pascal_range_index import capacity,exact_height
from vindex_history import digest,uint
from weighted_group_dictionary import branch


@lru_cache(None)
def budget(i):
    require(uint(i),'invalid certificate birth ordinal')
    return exact_height((i+2)//3)


def age_mass_run(i):
    h=budget(i)
    return h,3*capacity(h,h,h)+1


class Geometry:
    """For N certificates use a common integer unit 2^-B and exactly one consecutive dyadic span per birth."""
    def __init__(self,n,*,mass_run=age_mass_run):
        require(uint(n),'invalid chronological certificate count')
        self.count=n
        self.B=mass_run(n-1)[0] if n else 0
        self.starts=[]
        self.coords=[]
        self.units=[]
        start=coordinate=0
        while start<n:
            h,end=mass_run(start)
            stop=min(n,end)
            require(start<stop and 0<=h<=self.B,'invalid chronological budget run')
            step=1<<(self.B-h)
            self.starts.append(start)
            self.coords.append(coordinate)
            self.units.append(step)
            coordinate+=(stop-start)*step
            start=stop
        self.total=coordinate
        self.excess=(coordinate-1).bit_length()-self.B if coordinate else 0

    def coord(self,i):
        require(uint(i) and i<=self.count,'ordinal outside chronological catalogue')
        if i==self.count:
            return self.total
        band=bisect_right(self.starts,i)-1
        return self.coords[band]+(i-self.starts[band])*self.units[band]

    def split(self,a,e):
        require(0<=a<a+1<e<=self.count,'native age split requires at least two chronological leaves')
        lo=self.coord(a)
        hi=self.coord(e)-1
        bit=(lo^hi).bit_length()-1
        mid=((lo>>bit)+1)<<bit
        band=bisect_right(self.coords,mid)-1
        q,r=divmod(mid-self.coords[band],self.units[band])
        k=self.starts[band]+q
        require(not r and a<k<e,'unaligned chronological certificate split')
        return k

    def path(self,i):
        require(uint(i) and i<self.count,'selected certificate is outside the root')
        a=0
        e=self.count
        cut=[]
        while e>a+1:
            k=self.split(a,e)
            cut.append((k-a,e-k,i<k))
            if i<k:
                e=k
            else:
                a=k
        return cut


@lru_cache(maxsize=512)
def geometry(n):
    return Geometry(n)


def age_root(leaves,*,mass_run=age_mass_run):
    """Hash a chronological birth stream in linear native joins and logarithmic working space."""
    peaks=[]
    h,next_band=mass_run(0)
    for i,value in enumerate(leaves):
        require(digest(value),'invalid typed certificate leaf')
        if i==next_band:
            h,next_band=mass_run(i)
        exponent=-h
        n=1
        while peaks and peaks[-1][0]==exponent:
            _,m,old=peaks.pop()
            value=branch(m,old,n,value)
            n+=m
            exponent+=1
        peaks.append((exponent,n,value))
    if not peaks:
        return TreeHash.empty
    _,n,value=peaks.pop()
    for _,m,old in reversed(peaks):
        value=branch(m,old,n,value)
        n+=m
    return value


def read(count,i,leaf,proof,*,scheme=geometry):
    """Return the calculated native root; siblings are bottom-up hashes with implicit counts and directions."""
    require(digest(leaf) and type(proof) is bytes,'invalid chronological proof')
    path=scheme(count).path(i)
    require(len(proof)==32*len(path),'incorrect chronological certificate proof size')
    h=leaf
    for j,(l,r,left) in enumerate(reversed(path)):
        sibling=proof[32*j:32*j+32]
        h=branch(l,h,r,sibling) if left else branch(l,sibling,r,h)
    return h


def read_many(count,leaves,proof,*,scheme=geometry):
    """Calculate the root from (birth ID, typed digest) pairs and the opaque frontier in left-to-right order."""
    pairs=sorted(leaves.items() if hasattr(leaves,'items') else leaves)
    ids=[i for i,_ in pairs]
    require(type(proof) is bytes and all(uint(i) and i<count and digest(h) for i,h in pairs)
            and all(a<b for a,b in zip(ids,ids[1:])),'invalid chronological multiproof selection')
    g=scheme(count)
    cursor=0
    def visit(a,e,lo,hi):
        nonlocal cursor
        if lo==hi:
            require(cursor+32<=len(proof),'missing opaque chronological term')
            cursor+=32
            return proof[cursor-32:cursor]
        if a+1==e:
            return pairs[lo][1]
        k=g.split(a,e)
        at=bisect_left(ids,k,lo,hi)
        return branch(k-a,visit(a,k,lo,at),e-k,visit(k,e,at,hi))
    h=visit(0,count,0,len(ids)) if count else TreeHash.empty
    require(cursor==len(proof),'trailing chronological multiproof hashes')
    return h


@dataclass(slots=True,eq=False)
class Node:
    count:int
    value:bytes
    left:object=None
    right:object=None
    parent:object=None


@dataclass(frozen=True,slots=True)
class Head:
    size:int
    count:int
    digest:bytes


class AgeCatalogue:
    def __init__(self,leaves=(),*,source_size=0,mass_run=age_mass_run):
        self.mass_run=mass_run
        self.leaves=[]
        self.peaks=[]
        self.root=None
        self.head=Head(source_size,0,TreeHash.empty)
        self.last_work={}
        self._update(source_size,tuple(leaves),())

    def _update(self,size,adds,patches):
        require(uint(size) and uint(len(self.leaves)+len(adds)) and all(digest(h) for h in adds),
                'invalid chronological certificate additions')
        seen=set()
        for i,h in patches:
            require(uint(i) and i<len(self.leaves) and i not in seen and digest(h),'invalid certificate replacement')
            seen.add(i)
        dirty=set()
        changed=[]
        rewrites=0
        for i,h in patches:
            v=self.leaves[i]
            if v.value!=h:
                rewrites+=1
                v.value=h
                changed.append(v)
        band,next_band=self.mass_run(len(self.leaves)) if adds else (0,0)
        for h in adds:
            if len(self.leaves)==next_band:
                band,next_band=self.mass_run(len(self.leaves))
            exponent=-band
            node=Node(1,h)
            self.leaves.append(node)
            while self.peaks and self.peaks[-1][0]==exponent:
                _,left=self.peaks.pop()
                parent=Node(left.count+node.count,b'',left,node)
                left.parent=node.parent=parent
                node=parent
                dirty.add(parent)
                exponent+=1
            self.peaks.append((exponent,node))
        for v in changed:
            p=v.parent
            while p is not None and p not in dirty:
                dirty.add(p)
                p=p.parent
        def refresh(v):
            if v in dirty:
                l,r=v.left,v.right
                refresh(l)
                refresh(r)
                v.value=branch(l.count,l.value,r.count,r.value)
        fold=0
        if adds or rewrites:
            suffix=None
            for _,v in reversed(self.peaks):
                refresh(v)
                if suffix is None:
                    suffix=v
                else:
                    value=branch(v.count,v.value,suffix.count,suffix.value)
                    suffix=Node(v.count+suffix.count,value,v,suffix)
                    fold+=1
            self.root=suffix
        self.head=Head(size,len(self.leaves),self.root.value if self.root else TreeHash.empty)
        self.last_work=dict(added=len(adds),rewritten=rewrites,perfect_joins=len(dirty),tail_joins=fold)
        return self.head

    def publish(self,size,append=(),*,rewrite=()):
        require(uint(size) and size>self.head.size,'non-increasing original source release')
        pairs=rewrite.items() if hasattr(rewrite,'items') else rewrite
        return self._update(size,tuple(append),tuple(pairs))

    def prove(self,i):
        require(uint(i) and i<self.head.count,'unknown certificate birth ordinal')
        node=self.root
        rank=i
        siblings=[]
        while node.left is not None:
            if rank<node.left.count:
                siblings.append(node.right.value)
                node=node.left
            else:
                siblings.append(node.left.value)
                rank-=node.left.count
                node=node.right
        return b''.join(reversed(siblings))

    def prove_many(self,selected):
        ids=sorted(selected)
        require(all(uint(i) and i<self.head.count for i in ids) and all(a<b for a,b in zip(ids,ids[1:])),
                'unknown or repeated chronological certificate')
        hashes=[]
        def visit(v,a,lo,hi):
            if lo==hi:
                hashes.append(v.value)
            elif v.left is not None:
                k=a+v.left.count
                at=bisect_left(ids,k,lo,hi)
                visit(v.left,a,lo,at)
                visit(v.right,k,at,hi)
        if self.root:
            visit(self.root,0,0,len(ids))
        return b''.join(hashes)
