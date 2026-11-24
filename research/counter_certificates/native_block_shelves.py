"""Exact ordered physical blocks charged for the union of transactions reading each block."""

from collections import defaultdict

from packed_digit_runs import require


class _Min:
    def __init__(self,n,inf):
        self.n=1<<(n-1).bit_length()
        self.val=[(inf,i) for i in range(2*self.n)]
        self.lazy=[0]*(2*self.n)

    def shift(self,idx,amount):
        prior,source=self.val[idx]
        self.val[idx]=(prior+amount,source)
        self.lazy[idx]+=amount

    def descend(self,i):
        if self.lazy[i]:
            self.shift(2*i,self.lazy[i])
            self.shift(2*i+1,self.lazy[i])
            self.lazy[i]=0

    def put(self,j,val):
        i,l,r=1,0,self.n
        while r-l>1:
            self.descend(i)
            m=(l+r)//2
            if j<m:
                i,r=2*i,m
            else:
                i,l=2*i+1,m
        self.val[i]=(val,j)
        self.lazy[i]=0
        while i>1:
            i//=2
            self.val[i]=min(self.val[2*i],self.val[2*i+1])

    def add(self,lo,hi,v):
        def update(i,l,r):
            if lo<=l and r<=hi:
                self.shift(i,v)
                return
            self.descend(i)
            m=(l+r)//2
            if lo<m:
                update(i*2,l,m)
            if m<hi:
                update(i*2+1,m,r)
            self.val[i]=min(self.val[i*2],self.val[i*2+1])
        update(1,0,self.n)


def shelves(sizes,demand,block,fee,*,greedy=False):
    n=len(sizes)
    require(n==len(demand) and fee>=0 and all(0<x<=block for x in sizes),'invalid native shelf options')
    if not n:
        return [],0
    def score(groups):
        return block*len(groups)+fee*sum(len({q for j in range(l,r) for q in demand[j]}) for l,r in groups)
    if greedy:
        out=[]
        at=occupied=0
        for j,size in enumerate(sizes):
            if occupied+size>block:
                out.append((at,j))
                occupied=0
                at=j
            occupied+=size
        out.append((at,n))
        return out,score(out)
    inf=1+n*block+fee*sum(map(len,demand))
    tree=_Min(n,inf)
    last=defaultdict(lambda:-1)
    first=used=cost=0
    prev=[]
    for j,(size,asks) in enumerate(zip(sizes,demand,strict=True)):
        tree.put(j,cost)
        for q in asks:
            require(last[q]<j,'duplicate batch incidence within a page')
            tree.add(last[q]+1,j+1,fee)
            last[q]=j
        used+=size
        while used>block:
            tree.put(first,inf)
            used-=sizes[first]
            first+=1
        val,best=tree.val[1]
        cost=val+block
        prev.append(best)
    end=n
    groups=[]
    while end:
        start=prev[end-1]
        groups.append((start,end))
        end=start
    groups.reverse()
    require(cost==score(groups),'physical shelf reconstruction differs from its DP price')
    return groups,cost
