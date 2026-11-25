"""Exact expected native sibling-computation marginals on a shared historical version DAG."""

from fractions import Fraction
from heapq import heapify,heappop,heappush
from math import comb,lcm

from packed_digit_runs import require


class Jobs:
    """Children precede parents. No one issued tree may contain one native handle at multiple leaf ranges."""
    def __init__(self,children,roots,k=1,*,distinct=False,exact=False,weights=None,scale_points=False):
        require(type(k) is int and k>=1 and all(r==-1 or 0<=r<len(children) for r in roots),"invalid native query schedule")
        self.child=children;self.parents=[[] for _ in children]
        self.size=[]
        for u,cs in enumerate(children):
            require(not cs or len(cs)==2 and all(0<=v<u for v in cs) and cs[0]!=cs[1],"not a valid native binary node")
            self.size.append(sum(self.size[v] for v in cs) if cs else 1)
            for v in cs:self.parents[v].append(u)
        self.weights=list(weights) if weights is not None else [1]*len(children)
        require(len(self.weights)==len(children) and all(v>=0 for v in self.weights),"invalid native operation cost")
        self.nroots=sum(r>=0 for r in roots)
        require(not scale_points or k==1,"integral LCM scaling currently requires point requests")
        self.denominator=1
        if scale_points:
            for r in roots:
                if r>=0:self.denominator=lcm(self.denominator,self.size[r])
        rational=Fraction if exact else lambda x,y:x/y
        # Coefficients of Q_e(s) for every positive degree. The constant cancels on every edge.
        moments=[[0]*k for _ in children]
        for r in roots:
            if r<0:continue
            size=self.size[r]
            if scale_points:coeffs=[-(self.denominator//size)]
            elif distinct:
                draws=min(size,k);coef=[1]
                for j in range(draws):
                    factor=size-j
                    coef=[(coef[i] if i<len(coef) else 0)-(rational(1,factor)*coef[i-1] if i else 0)
                          for i in range(len(coef)+1)]
                coeffs=coef[1:]
            else:coeffs=[rational((-1)**j*comb(k,j),size**j) for j in range(1,k+1)]
            for j,c in enumerate(coeffs):moments[r][j]+=c
        self.base=[0]*len(children)
        for u in reversed(range(len(children))):
            for v in children[u]:
                su=self.size[u];sv=self.size[v]
                edge=0
                for j,c in enumerate(moments[u],1):
                    edge+=c*(sv**j-su**j)
                    moments[v][j-1]+=c
                self.base[v]+=edge
        require(exact or min(self.base,default=0)>=-1e-7,"invalid floating edge probabilities")
        self.base=[max(0,x) for x in self.base]

    def factors(self,selected):
        need=self.base.copy()
        under=self.weights.copy()
        for u in range(len(self.child)):
            under[u]+=sum(under[v] for v in self.child[u] if v not in selected)
        for u in reversed(range(len(self.child))):
            if u not in selected:
                for v in self.child[u]:need[v]+=need[u]
        return need,under

    def cost(self,selected):
        need,_=self.factors(selected)
        return sum(w*p for v,(w,p) in enumerate(zip(self.weights,need,strict=True)) if v not in selected)

    def greedy(self,limit,*,pinned=(),check=False,eligible=None):
        chosen=set(pinned);order=[];saved=[]
        need,under=self.factors(chosen)
        allowed=range(len(need)) if eligible is None else eligible
        heap=[(-need[i]*under[i],i) for i in allowed if i not in chosen];heapify(heap)
        influenced=repairs=0
        while heap and len(order)<limit:
            upper,u=heappop(heap);gain=max(0,need[u])*under[u]
            # Heap entries are decreasing upper bounds. Equal candidates need no extra scans.
            if heap and -gain>heap[0][0]:
                heappush(heap,(-gain,u));repairs+=1;continue
            if check:
                n,w=self.factors(chosen)
                require(all(x==y for i,(x,y) in enumerate(zip(n,need)) if i not in chosen)
                        and all(x==y for i,(x,y) in enumerate(zip(w,under)) if i not in chosen)
                        and gain==max((n[i]*w[i] for i in allowed if i not in chosen),default=0),
                        "incremental marginal is not the optimal next direct native word")
            chosen.add(u);order.append(u);saved.append(gain)
            old_need,old_under=need[u],under[u]
            pending=list(self.parents[u])
            while pending:
                v=pending.pop()
                if v in chosen:continue
                under[v]-=old_under
                require(under[v]>=0,"one ancestor has multiple paths to the same native expression")
                pending.extend(self.parents[v]);influenced+=1
            pending=list(self.child[u])
            while pending:
                v=pending.pop()
                if v in chosen:continue
                need[v]-=old_need
                pending.extend(self.child[v]);influenced+=1
        return order,saved,dict(changed_factors=influenced,requeued_upper_bounds=repairs)


def native_graph(plan,posting_weight=False):
    n=len(plan.hashes)
    at=[None]*n
    for physical,handle in plan.id_by_old.items():at[handle]=physical-1
    edges=[()]*n;weights=[1]*n
    for i,ch in enumerate(plan.pairs):edges[at[i]]=tuple(at[v] for v in ch)
    if posting_weight:
        for j,n0 in enumerate(plan.counts):weights[at[j+plan.branch_rows]]=2+n0.bit_count()
    roots=[at[r-1] if r else -1 for r in plan.root_ids]
    inverse=[0]*n
    for i,u in enumerate(at):inverse[u]=i
    return edges,roots,weights,inverse


def native(plan,k=1,*,distinct=False,posting_weight=False):
    edges,roots,weights,inverse=native_graph(plan,posting_weight)
    return Jobs(edges,roots,k,distinct=distinct,weights=weights),inverse


def single_tree_optimum(children,root,budget,k=1,*,distinct=False,weights=None):
    """Exact cache of at most the specified size for one issued native tree and uniform requested leaves."""
    from functools import lru_cache
    require(type(budget) is int and budget>=0 and type(root) is int and 0<=root<len(children),"invalid single dated cache")
    jobs=Jobs(children,[root],k,distinct=distinct,exact=True,weights=weights)
    size=jobs.size[root]
    q=[(Fraction(comb(size-s,min(size,k)),comb(size,min(size,k))) if distinct else Fraction(size-s,size)**k)
       if s<=size else 0 for s in jobs.size]
    choice={}
    @lru_cache(None)
    def solve(v,anchor,b):
        children_v=children[v]
        best=None
        for keep in range(min(1,b)+1):
            cost=0 if keep else jobs.weights[v]*(q[v]-q[anchor])
            if not children_v:
                if best is None or cost<best:best=cost;choice[v,anchor,b]=keep,0
                continue
            next_anchor=v if keep else anchor
            for left in range(b-keep+1):
                value=cost+solve(children_v[0],next_anchor,left)+solve(children_v[1],next_anchor,b-keep-left)
                if best is None or value<best:best=value;choice[v,anchor,b]=keep,left
        return best
    value=solve(root,root,budget)
    retained=set();pending=[(root,root,budget)]
    while pending:
        v,anchor,b=pending.pop();keep,left=choice[v,anchor,b]
        if keep:retained.add(v);anchor=v
        if children[v]:
            pending.extend(((children[v][0],anchor,left),(children[v][1],anchor,b-keep-left)))
    require(len(retained)<=budget and jobs.cost(retained)==value,"inconsistent exact cache construction")
    return value,retained


def contiguous_spans(children,roots):
    dates=[r for r in roots if r>=0]
    n=len(dates);first=[n]*len(children);last=[-1]*len(children);count=[0]*len(children)
    for e,r in enumerate(dates):
        first[r]=min(first[r],e);last[r]=e;count[r]+=1
    for u in reversed(range(len(children))):
        for v in children[u]:
            first[v]=min(first[v],first[u]);last[v]=max(last[v],last[u]);count[v]+=count[u]
    require(all(c==b-a+1 for a,b,c in zip(first,last,count,strict=True)),"an issued handle has nonconsecutive visibility")
    return list(zip(first,last)),dates


def population_factors(children,roots,selected,k=1,*,distinct=False,weights=None):
    """Exact small-instance population sweep. The native implementation counting-sorts endpoints."""
    span,dates=contiguous_spans(children,roots)
    sizes=[]
    for cs in children:sizes.append(sum(sizes[c] for c in cs) if cs else 1)
    weights=[1]*len(children) if weights is None else weights
    demands={};sums=[[0,0,0] for _ in children]
    for u,cs in enumerate(children):
        if not cs:continue
        a,b=span[u]
        for j,v in enumerate((u,*cs)):
            ls=demands.setdefault(sizes[v],[])
            ls.extend(((a,u,j,-1),(b+1,u,j,1)))
    profiles=[sizes[v] for v in dates]
    ks=[k]*len(dates) if isinstance(k,int) else k
    require(len(ks)==len(dates) and all(type(v) is int and v>0 for v in ks),"invalid query population law")
    for s,ops in demands.items():
        active=prev=0;prefix=Fraction(0)
        for e,u,j,sign in sorted(ops):
            if e!=prev:
                if active:
                    for d in range(prev,e):
                        n=profiles[d];b=ks[d]
                        prefix+=(Fraction(comb(n-s,min(n,b)),comb(n,min(n,b))) if distinct else Fraction(n-s,n)**b)
                else:prefix=Fraction(0)
                prev=e
            sums[u][j]+=sign*prefix;active-=sign
    need=[0]*len(children);work=list(weights)
    for u in reversed(range(len(children))):
        for j,v in enumerate(children[u],1):
            need[v]+=sums[u][j]-sums[u][0]+(0 if u in selected else need[u])
    for u,cs in enumerate(children):work[u]+=sum(work[v] for v in cs if v not in selected)
    return need,work
