"""Optimize sorted native range proofs from their two endpoint marginals, subject to worst budgets."""

from dataclasses import dataclass
from itertools import accumulate
from math import inf

from pascal_range_index import Layout, Node, fork
from point_range_capacity import best_budgets,split
from snapshot_hash_archive import occurrence


def all_keyed(keys):
    first=[0]*len(keys)
    last=first.copy()
    a=0
    while a<len(keys):
        b=a+1
        while b<len(keys) and keys[b][0]==keys[a][0]:
            b+=1
        for i in range(a,b):
            first[max(0,i-1)]+=b-i
            last[min(i+1,len(keys)-1)]+=i-a+1
        a=b
    return first,last


def weighted_cost(tree,first,last):
    return sum(r*p+l*q for (l,r),p,q in zip(tree.directions(),first,last,strict=True))


def knuth(first,last):
    """Exact triangle DP; the fork toll is the workload intersecting that interval."""
    n=len(first)
    if len(last)!=n or min([0,*first,*last])<0 or sum(first)!=sum(last):
        raise ValueError('invalid native window marginals')
    p=list(accumulate(first,initial=0))
    q=list(accumulate(last,initial=0))
    if any(a<b for a,b in zip(p,q)):
        raise ValueError('marginals cannot belong to ordered windows')
    cost=[[0]*(n+1) for _ in range(n)]
    opt=[[0]*(n+1) for _ in range(n)]
    for i in range(n):
        opt[i][i+1]=i+1
    for length in range(2,n+1):
        for i in range(n+1-length):
            j=i+length
            low=max(i+1,opt[i][j-1]); high=min(j-1,opt[i+1][j])
            best=inf
            for k in range(low,high+1):
                trial=cost[i][k]+cost[k][j]
                if trial<=best:
                    best,at=trial,k
            opt[i][j]=at
            cost[i][j]=best+p[j]-q[i]
    offset=sum(p[i+1]-q[i] for i in range(n))-sum(first)
    return (cost[0][n]-offset if n else 0),opt


@dataclass(frozen=True,slots=True)
class Metrics:
    size:int=1
    height:int=0
    left:int=0
    right:int=0
    hidden:int=0

    def after(self,b):
        return Metrics(self.size+b.size,1+max(self.height,b.height),max(1+self.left,b.left),
                       max(self.right,1+b.right),max(1+max(self.hidden,b.hidden),self.right+b.left))


class WorkNode:
    def __init__(self,lo,hi,left=None,right=None):
        self.lo,self.hi,self.left,self.right=lo,hi,left,right
        self.parent=None
        self.summary=Metrics()
        if left is not None:
            self.refresh()

    def refresh(self):
        self.left.parent=self.right.parent=self
        self.lo,self.hi=self.left.lo,self.right.hi
        self.summary=self.left.summary.after(self.right.summary)

    def replace(self,which):
        if which=='right':
            ab,c=self.left,self.right
            a,b=ab.left,ab.right
            ab.left,ab.right=b,c
            self.left,self.right=a,ab
            ab.refresh()
        else:
            a,bc=self.left,self.right
            b,c=bc.left,bc.right
            bc.left,bc.right=a,b
            self.left,self.right=bc,c
            bc.refresh()
        v=self
        while v is not None:
            v.refresh()
            v=v.parent


def base_tree(n,height,limit):
    def make(start,size,constraints):
        if size==1:
            return WorkNode(start,start+1)
        m,a,b=split(*constraints,size)
        return WorkNode(start,start+size,make(start,m,a),make(start+m,size-m,b))
    return make(0,n,(height,limit-height,height,height)) if n else None


def rotate(root,first,last,height,limit,max_sweeps):
    """Monotone constrained optimization; each move's objective change and ancestor bounds are exact."""
    if root is None:
        return 0,0
    p=list(accumulate(first,initial=0))
    q=list(accumulate(last,initial=0))
    steps=gain=0
    def fit(v,summary):
        while True:
            if summary.height>height or summary.hidden>limit:
                return False
            par=v.parent
            if par is None:
                return True
            summary=summary.after(par.right.summary) if par.left is v else par.left.summary.after(summary)
            v=par
    for _ in range(max_sweeps):
        improved=False
        todo=[root]
        while todo:
            v=todo.pop()
            if v.left is None:
                continue
            l,r=v.left,v.right
            choices=[]
            if l.left is not None:
                a,b,c=l.left,l.right,r
                reward=q[a.hi]-q[a.lo]-(p[c.hi]-p[c.lo])
                if reward>0:
                    choices.append((reward,'right',a.summary.after(b.summary.after(c.summary))))
            if r.left is not None:
                a,b,c=l,r.left,r.right
                reward=p[c.hi]-p[c.lo]-(q[a.hi]-q[a.lo])
                if reward>0:
                    choices.append((reward,'left',a.summary.after(b.summary).after(c.summary)))
            for reward,how,new in sorted(choices,key=lambda x:-x[0]):
                if fit(v,new):
                    v.replace(how)
                    steps+=1;gain+=reward
                    improved=True
                    break
            todo.extend((v.right,v.left))
        if not improved:
            break
    return steps,gain


def layout(rows,workroot):
    """Materialize a chosen alphabetic topology using the unmodified occurrence and ASbranch hashes."""
    result=Layout([])
    result.rows=sorted(rows)
    result.keys=[(k,p) for k,p,_ in result.rows]
    result.count=len(result.rows)
    def visit(v):
        if v.left is None:
            return Node(v.lo,v.hi,occurrence(*result.rows[v.lo]))
        return fork(visit(v.left),visit(v.right))
    if workroot is not None:
        result.root=visit(workroot)
        result.digest=result.root.digest
    return result


def tune(rows,first,last,sweeps=32):
    n=len(rows)
    cap=best_budgets(n)[0]
    height,limit=cap
    root=base_tree(n,height,limit)
    initial=weighted_cost(layout(rows,root),first,last)
    steps,gain=rotate(root,first,last,height,limit,sweeps)
    result=layout(rows,root)
    cost=weighted_cost(result,first,last)
    assert root.summary.height<=height and root.summary.hidden<=limit and initial-cost==gain
    return result,dict(point=height,range_limit=limit,actual_point=root.summary.height,actual_range=root.summary.hidden,
                       prior_objective=initial,optimized_objective=cost,rotations=steps)


def constrained_optimum(first,last,height,limit,*,state_limit=None,directions=None):
    """Exact minimum over feasible ordered shapes, optionally stop after an explicit workspace limit."""
    from functools import lru_cache
    from point_range_capacity import capacity
    n=len(first)
    p=list(accumulate(first,initial=0))
    q=list(accumulate(last,initial=0))
    left,right=(height,height) if directions is None else directions
    if not n or len(last)!=n or height<0 or limit<height or not n<=capacity(height,limit-height,left,right):
        raise ValueError('unattainable weighted range instance')
    extra=limit-height
    choices={}
    states=0
    @lru_cache(None)
    def price(i,j,h,l,r):
        nonlocal states
        if j==i+1:
            return 0
        states+=1
        if state_limit is not None and states>state_limit:
            raise OverflowError('configured exact-state budget exceeded')
        cap=h+extra
        best=inf
        old=set()
        for u in range(min(h,cap)+1):
            la,ra=l-1,min(h-1,r,u)
            lb,rb=min(h-1,l,cap-u),r-1
            args=la,ra,lb,rb
            if args in old:
                continue
            old.add(args)
            low=max(i+1,j-capacity(h-1,extra,lb,rb))
            high=min(j-1,i+capacity(h-1,extra,la,ra))
            for k in range(low,high+1):
                left=price(i,k,h-1,la,ra)
                right=price(k,j,h-1,lb,rb)
                total=left+right+(p[j]-p[k])+(q[k]-q[i])
                if total<best:
                    best=total
                    choices[i,j,h,l,r]=(k,la,ra,lb,rb)
        if best==inf:
            raise AssertionError('no feasible weighted native cut')
        return best
    def build(i,j,h,l,r):
        if j==i+1:
            return WorkNode(i,j)
        k,la,ra,lb,rb=choices[i,j,h,l,r]
        return WorkNode(i,j,build(i,k,h-1,la,ra),build(k,j,h-1,lb,rb))
    fee=price(0,n,height,left,right)
    tree=build(0,n,height,left,right)
    price.cache_clear()
    return tree,fee,states
