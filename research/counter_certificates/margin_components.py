"""A sparse alternating residual graph and a scalar certificate for every incidence implied by the authentic margins."""

from collections import deque
from bisect import bisect_left
from itertools import accumulate

from packed_digit_runs import require


class RangeGraph:
    """Replace row-to-column runs of genuine zeros by a shared downward segment tree."""
    def __init__(self,n,add_node,add_arc,columns):
        base=1<<(max(1,n)-1).bit_length();self.base=base
        self.ids=[None]*(2*base)
        for j,c in enumerate(columns):self.ids[base+j]=c
        for i in reversed(range(1,base)):
            children=[v for v in self.ids[2*i:2*i+2] if v is not None]
            if len(children)==2:
                self.ids[i]=add_node()
                for v in children:add_arc(self.ids[i],v)
            elif children:self.ids[i]=children[0]
        self.add=add_arc

    def attach(self,row,a,b):
        a+=self.base;b+=self.base
        while a<b:
            if a&1:self.add(row,self.ids[a]);a+=1
            if b&1:b-=1;self.add(row,self.ids[b])
            a//=2;b//=2


def zero_runs(a,b,ones,add):
    start=a
    for p in ones:
        require(start<=p<b,'unordered original incidence')
        if start<p:add(start,p)
        start=p+1
    if start<b:add(start,b)


def check_assignment(scope,actual):
    """This checks the producer's optional hint, independent of the receiving rank certificate."""
    require(set(actual)==set(scope.unknown),'wrong residual key set')
    counts=[0]*scope.n
    for k,(a,b,r) in scope.unknown.items():
        pp=actual[k]
        require(len(pp)==r and all(a<=p<b for p in pp) and all(i<j for i,j in zip(pp,pp[1:])),
                'invalid residual source row')
        for p in pp:counts[p]+=1
    require(counts==scope.cols,'residual source assignment misses its fanout')


def components(scope,actual,*,peeling=False):
    from scipy.sparse import csr_matrix
    from scipy.sparse.csgraph import connected_components
    import numpy as np
    check_assignment(scope,actual)
    graph=[]
    def node():graph.append([]);return len(graph)-1
    def arc(a,b):graph[a].append(b)
    keys=sorted(actual);rows={k:node() for k in keys};cols=[node() for _ in range(scope.n)]
    real=len(graph)
    stripes=RangeGraph(scope.n,node,arc,cols)
    for k,(a,b,_) in scope.unknown.items():
        for p in actual[k]:arc(cols[p],rows[k])
        zero_runs(a,b,actual[k],lambda l,h:stripes.attach(rows[k],l,h))
    ends=[0,*accumulate(map(len,graph))]
    edges=np.fromiter((x for links in graph for x in links),dtype=np.int64,count=ends[-1])
    data=csr_matrix((np.ones(len(edges),dtype=np.int8),edges,ends),shape=(len(graph),len(graph)))
    n,labels=connected_components(data,directed=True,connection='strong')
    original=[0]*n
    for i in range(real):original[labels[i]]=1
    ports=[set() for _ in range(n)];indeg=[0]*n
    for i,links in enumerate(graph):
        v=labels[i]
        for j in links:
            u=labels[j]
            if v!=u and u not in ports[v]:ports[v].add(u);indeg[u]+=1
    queue=deque(i for i,d in enumerate(indeg) if d==0);order=[]
    ranks=original.copy()
    while queue:
        v=queue.popleft();order.append(v)
        for u in ports[v]:
            ranks[u]=max(ranks[u],ranks[v]+original[u]);indeg[u]-=1
            if not indeg[u]:queue.append(u)
    stats=dict(vertices=len(graph),arcs=len(edges),components=n,levels=max(ranks,default=0))
    if peeling:
        # Ordinary iterative zero/full row/column peeling leaves vertices between two directed cycles.
        cyclic=[x>1 for x in np.bincount(labels,minlength=n)]
        before=cyclic.copy();after=cyclic.copy()
        for v in order:
            if before[v]:
                for u in ports[v]:before[u]=True
        for v in reversed(order):
            after[v]|=any(after[u] for u in ports[v])
        core=[bool(before[i] and after[i]) for i in range(n)]
        stats['core_rows']={k for k,i in rows.items() if core[labels[i]]}
        stats['core_cols']=[core[labels[i]] for i in cols]
    return {k:ranks[labels[i]] for k,i in rows.items()},[ranks[labels[i]] for i in cols],stats


def check_labels(scope,rows,cols,facts=()):
    """No private incidence matrix is needed: a nonnegative sum vanishes iff each claimed sign is right."""
    require(set(rows)==set(scope.unknown) and len(cols)==scope.n,'incomplete margin labels')
    bound=scope.n+len(rows)
    require(all(type(x) is int and 0<=x<=bound for x in (*rows.values(),*cols)),'out-of-range margin label')
    lhs=sum(rows[k]*q for k,(_,_,q) in scope.unknown.items())-sum(x*y for x,y in zip(cols,scope.cols,strict=True))
    order=sorted(range(scope.n),key=cols.__getitem__);j=0
    number=[0]*(scope.n+1);mass=number.copy();rhs=0
    def prefix(i,w):
        value=0
        while i:
            value+=w*number[i]-mass[i];i-=i&-i
        return value
    for key in sorted(rows,key=rows.__getitem__):
        a,b,_=scope.unknown[key];w=rows[key]
        while j<len(order) and cols[order[j]]<w:
            p=order[j];j+=1;i=p+1
            while i<=scope.n:
                number[i]+=1;mass[i]+=cols[p];i+=i&-i
        rhs+=prefix(b,w)-prefix(a,w)
    for k,p in set(facts):
        a,b,_=scope.unknown.get(k,(0,0,0))
        require(a<=p<b,'invalid licensed residual cell')
        gap=rows[k]-cols[p]
        lhs-=gap;rhs-=max(0,gap)
    require(lhs==rhs,'margin ranks do not certify their claimed strict memberships')
    return True


def decision(scope,rows,cols,key,p):
    require(0<=p<scope.n,'unadmitted raw position')
    if scope.known_one(key,p):return True
    a,b,_=scope.unknown.get(key,(0,0,0))
    if not a<=p<b:return False
    h=rows[key]-cols[p]
    return (h>0) if h else None


def unresolved_counts(scope,rows,cols):
    """Count tied allowed cells without enumerating a rectangular incidence matrix."""
    bins={}
    for p,value in enumerate(cols):bins.setdefault(value,[]).append(p)
    return {k:bisect_left(bins.get(rows[k],()),b)-bisect_left(bins.get(rows[k],()),a)
            for k,(a,b,_) in scope.unknown.items()}
