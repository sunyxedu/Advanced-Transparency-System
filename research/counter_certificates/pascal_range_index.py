"""Ordered native Merkle layouts for contiguous openings and their exact worst hidden frontier."""

from bisect import bisect_left
from dataclasses import dataclass
from math import comb
from functools import lru_cache

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from snapshot_hash_archive import occurrence,validate
from weighted_group_dictionary import branch


@lru_cache(None)
def parameters(n):
    require(type(n) is int and n>=0,'invalid sorted leaf count')
    h=0
    while comb(h,h//2)<n:
        h+=1
    return h//2,h-h//2


@lru_cache(None)
def split_count(a,b,n):
    require(a>0 and b>0 and 2<=n<=comb(a+b,a),'invalid constant-weight subtree')
    left_capacity=comb(a+b-1,a-1)
    right_capacity=comb(a+b-1,a)
    return min(left_capacity,n-1,max(1,n//2,n-right_capacity))


@lru_cache(None)
def capacity(h,left,right):
    """Maximum live leaves with interval cap h and directional turn caps left/right."""
    require(min(h,left,right)>=0 and max(left,right)<=h,'invalid native boundary capacities')
    if not h or not left or not right:
        return 1
    return max(capacity(h-1,left-1,min(right,j,h-1))+capacity(h-1,min(left,h-j,h-1),right-1)
               for j in range(h+1))


def exact_height(n):
    require(type(n) is int and n>=0,'invalid occurrence count')
    h=max(0,n-1).bit_length()
    while capacity(h,h,h)<n:
        h+=1
    return h


def optimal_split(h,p,s,n):
    # Prefer the most even feasible child counts; choosing n below capacity is allowed.
    best=None
    for j in range(h+1):
        left=(h-1,p-1,min(s,j,h-1))
        right=(h-1,min(p,h-j,h-1),s-1)
        a,b=capacity(*left),capacity(*right)
        if a+b>=n:
            m=min(a,n-1,max(1,n//2,n-b))
            candidate=abs(n-2*m),abs(h-2*j),m,left,right
            if best is None or candidate<best:
                best=candidate
    if best is None:
        raise ValueError('insufficient native range capacity')
    return best[2:]


@dataclass
class Node:
    first:int
    stop:int
    digest:bytes
    left:object=None
    right:object=None

    @property
    def count(self):
        return self.stop-self.first


def fork(left,right):
    require(left.stop==right.first,'nonconsecutive sorted parts')
    return Node(left.first,right.stop,branch(left.count,left.digest,right.count,right.digest),left,right)


class Layout:
    def __init__(self,rows,mode='pascal',groups=1):
        require(mode in ('pascal','exact','rfc') and type(groups) is int and groups>=1,'invalid range layout')
        self.rows=sorted(rows)
        self.keys=[(k,p) for k,p,_ in self.rows]
        require(all(a<b for a,b in zip(self.keys,self.keys[1:])),'repeated sorted occurrence')
        self.count=len(self.rows)
        def make(i,n,limits):
            if n==1:
                return Node(i,i+1,occurrence(*self.rows[i]))
            if mode=='rfc':
                m=split_size(n)
                l=r=None
            elif mode=='exact':
                m,l,r=optimal_split(*limits,n)
            else:
                a,b=limits
                m=split_count(a,b,n)
                l,r=(a-1,b),(a,b-1)
            return fork(make(i,m,l),make(i+m,n-m,r))
        top=[]
        groups=min(groups,self.count)
        for j in range(groups):
            i=self.count*j//groups
            n=self.count*(j+1)//groups-i
            limits=(exact_height(n),)*3 if mode=='exact' else parameters(n)
            top.append(make(i,n,limits))
        def join(i,n):
            if n==1:
                return top[i]
            m=split_size(n)
            return fork(join(i,m),join(i+m,n-m))
        self.root=join(0,groups) if groups else None
        self.digest=self.root.digest if self.root else TreeHash.empty

    def directions(self):
        out=[]
        def walk(node,left,right):
            if node.left is None:
                out.append((left,right))
            else:
                walk(node.left,left+1,right);walk(node.right,left,right+1)
        if self.root is not None:
            walk(self.root,0,0)
        return out

    def worst_interval(self):
        greatest=0
        prior=start=stop=0
        worst=-1
        for j,(l,r) in enumerate(self.directions()):
            if r>greatest:
                greatest,prior=r,j
            if greatest+l>worst:
                worst,start,stop=greatest+l,prior,j+1
        return max(0,worst),start,stop

    def selected(self,queries,raw_size,positive_only=False):
        keep=set()
        outputs=set()
        for k,lo,hi,last in queries:
            validate(k,lo,hi,last,raw_size)
            if lo==hi:
                require(not positive_only,'empty positive window')
                continue
            a=bisect_left(self.keys,(k,lo));b=bisect_left(self.keys,(k,hi))
            if positive_only:
                require(hi==lo+1 and b==a+1,'absent requested leaf')
                guards=()
            elif last:
                a=max(a,b-1)
                guards=(b-1,b)
            else:
                guards=(a-1,b)
            keep.update(i for i in guards if 0<=i<self.count)
            keep.update(range(a,b))
            outputs.update(self.keys[i][1] for i in range(a,b))
        return sorted(keep),sorted(outputs)

    def cut(self,keys):
        out=[]
        def visit(node,a,b):
            if a==b:
                out.append([0,node.count,node.digest])
            elif node.left is None:
                k,pos,h=self.rows[node.first]
                out.append([1,k.to_bytes(32,'big'),pos,h])
            else:
                m=bisect_left(keys,node.right.first,a,b)
                out.append(2)
                visit(node.left,a,m);visit(node.right,m,b)
        if keys:
            visit(self.root,0,len(keys))
        return out

    def prove(self,queries,raw,*,positive_only=False):
        need,outputs=self.selected(queries,len(raw),positive_only)
        return [b'BHposit1' if positive_only else b'BHquery1',self.cut(need),[raw[p] for p in outputs]]


def worst_runs(root,budget):
    """Maximize true hidden boundary hashes over all nonempty selections with at most budget ordinal runs."""
    # Distinguish selecting no leaf from selecting interior leaves leaving both extremes outside.
    def visit(node):
        if node.left is None:
            return {(0,False,False):(0,0),(1,True,True):(0,1)}
        a=visit(node.left);b=visit(node.right)
        result={}
        for (i,first,l),(ha,ma) in a.items():
            for (j,r,last),(hb,mb) in b.items():
                runs=i+j-int(l and r)
                if runs>budget:
                    continue
                hidden=ha+hb+int(bool(i)!=bool(j))
                key=runs,first,last
                if key not in result or hidden>result[key][0]:
                    result[key]=hidden,ma | mb<<node.left.count
        return result
    if root is None or budget==0:
        return 0,0
    return max(row for key,row in visit(root).items() if key[0])
