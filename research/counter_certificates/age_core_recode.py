"""Reorder shared perfect subtrees of a certified uniform birth index under both historical depth deadlines."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from functools import lru_cache

from omega_age_catalogue import omega_mass_run
from packed_digit_runs import require
from validity_history import verify_points
from weighted_group_dictionary import branch


@dataclass(frozen=True,slots=True)
class Core:
    start:int
    height:int
    limit:int

    @property
    def size(self):return 1<<self.height


@lru_cache(maxsize=256)
def geometry(n,age_slack,tip_slack):
    return CoreGeometry(n,age_slack,tip_slack)


class CoreGeometry:
    def __init__(self,n,age_slack,tip_slack):
        require(type(n) is int and n>0 and (age_slack,tip_slack) in ((3,1),(2,3)), 'unsupported age and current bounds')
        self.count=n
        tip=(n-1).bit_length()
        self.logical=[]
        i=0
        while i<n:
            b,end=omega_mass_run(i)
            end=min(end,n)
            while i<end:
                h=(end-i).bit_length()-1
                if i:h=min(h,(i&-i).bit_length()-1)
                cap=min(b+age_slack,tip+tip_slack)-h
                require(cap>=0,'unrealizable native block')
                self.logical.append(Core(i,h,cap));i+=1<<h
        self.order=sorted(self.logical,key=lambda v:(v.limit,v.start))
        self.starts=[v.start for v in self.logical]
        self.physical=[];self.locations={};coords=[];x=p=0;scale=self.order[-1].limit
        for v in self.order:
            self.physical.append(p);self.locations[v.start]=p;p+=v.size
            step=1<<(scale-v.limit)
            require(x%step==0,'unaligned native code')
            coords.append(x);x+=step
        self.physical.append(p);coords.append(x)
        require(x<=1<<scale and p==n,'excess range-code mass')
        self.splits={}
        def build(a,e):
            if a+1<e:
                bit=(coords[a]^(coords[e]-1)).bit_length()-1
                split=((coords[a]>>bit)+1)<<bit
                j=bisect_left(coords,split,a+1,e)
                require(a<j<e and coords[j]==split,'invalid shared code boundary')
                self.splits[self.physical[a],self.physical[e]]=self.physical[j]
                build(a,j);build(j,e)
        build(0,len(self.order))

    def __getitem__(self,i):
        require(0<=i<self.count,'unknown certificate')
        v=self.logical[bisect_right(self.starts,i)-1]
        return self.locations[v.start]+i-v.start

    def core_at(self,i):
        j=bisect_right(self.physical,i)-1
        return self.order[j],self.physical[j]

    def split(self,a,b):
        return self.splits.get((a,b),(a+b)//2)


def uniform_root(chunks):
    pending=[]
    for size,h in chunks:
        while pending and pending[-1][0]==size:
            old,left=pending.pop();h=branch(old,left,size,h);size+=old
        pending.append((size,h))
    size,h=pending.pop()
    for old,left in reversed(pending):
        h=branch(old,left,size,h);size+=old
    return h


class CoreTree:
    def __init__(self,shape,hashes,*,original=None):
        require(len(hashes)==len(shape.logical) and all(type(v) is bytes and len(v)==32 for v in hashes),'incorrect recoding packet')
        self.layout=shape;self.original=original
        self.values={}
        for v,h in zip(shape.logical,hashes,strict=True):
            i=shape.locations[v.start];self.values[i,i+v.size]=h
        def build(i,j):
            if (i,j) not in self.values:
                p=shape.splits[i,j];self.values[i,j]=branch(p-i,build(i,p),j-p,build(p,j))
            return self.values[i,j]
        self.root=build(0,shape.count)

    def get(self,i,j):
        if (i,j) in self.values:return self.values[i,j]
        v,a=self.layout.core_at(i)
        require(j<=a+v.size and self.original is not None,'missing native uniform source subtree')
        return self.original.values[v.start+i-a,v.start+j-a]

    def proof(self,ids):
        chunks=[]
        def visit(i,j,lo,hi):
            if lo==hi:chunks.append(self.get(i,j))
            elif j>i+1:
                p=self.layout.split(i,j);mid=bisect_left(ids,p,lo,hi)
                visit(i,p,lo,mid);visit(p,j,mid,hi)
        if ids:visit(0,self.layout.count,0,len(ids))
        return b''.join(chunks)


class SharedCores:
    def __init__(self,index,age_slack,tip_slack):
        require(index.uniform is True,'original uniform source required')
        self.find=index.find;self.objects=index.objects;self.posts=index.posts;self.chains=index.chains
        self.layout=geometry(len(self.objects),age_slack,tip_slack);self.rank=self.layout
        self.cells=[index.tree.values[v.start,v.start+v.size] for v in self.layout.logical]
        require(uniform_root((v.size,h) for v,h in zip(self.layout.logical,self.cells,strict=True))==index.root,
                'shared subtrees open a different original root')
        self.tree=CoreTree(self.layout,self.cells,original=index.tree);self.root=self.tree.root


def recode(n,original,age_slack,tip_slack,proof):
    shape=geometry(n,age_slack,tip_slack)
    require(type(proof) is bytes and len(proof)==32*len(shape.logical),'wrong original core count')
    hashes=[proof[i:i+32] for i in range(0,len(proof),32)]
    require(uniform_root((v.size,h) for v,h in zip(shape.logical,hashes,strict=True))==original,'incorrect uniform commitment')
    return CoreTree(shape,hashes).root
