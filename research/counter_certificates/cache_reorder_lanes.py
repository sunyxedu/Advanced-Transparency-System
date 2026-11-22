"""Minimum cached exceptions to a single b-lane external permutation; reconstruct the actual retained subset."""

from bisect import bisect_left
from heapq import heappop,heappush
from packed_digit_runs import require
from verified_stream_shuffle import Tails


def greene(permutation,b):
    """Row insertion truncated after b rows; the union of b increasing subsequences has this cardinality."""
    require(b>=0,'negative lane count')
    rows=[]
    for x in permutation:
        for row in rows:
            j=bisect_left(row,x)
            if j==len(row):
                row.append(x)
                break
            row[j],x=x,row[j]
        else:
            if len(rows)<b:rows.append([x])
    return [len(row) for row in rows]


class Network:
    def __init__(self):self.adj=[]
    def node(self):
        self.adj.append([]);return len(self.adj)-1
    def arc(self,a,b,cap,cost=0):
        forward=[b,len(self.adj[b]),cap,cost]
        self.adj[b].append([a,len(self.adj[a]),0,-cost])
        self.adj[a].append(forward)
        return forward

    def flows(self,source,sink,b):
        # Forward arcs form a DAG in insertion order. Initialize feasible reduced costs in one pass.
        potentials=[None]*len(self.adj);potentials[source]=0
        for u,edges in enumerate(self.adj):
            if potentials[u] is None:continue
            for v,_,cap,cost in edges:
                if cap and (potentials[v] is None or potentials[v]>potentials[u]+cost):potentials[v]=potentials[u]+cost
        for _ in range(b):
            dist=[None]*len(self.adj);dist[source]=0;path=[None]*len(dist);queue=[(0,source)]
            while queue:
                d,u=heappop(queue)
                if d!=dist[u]:continue
                for slot,(v,back,cap,cost) in enumerate(self.adj[u]):
                    if not cap:continue
                    nd=d+cost+potentials[u]-potentials[v]
                    if dist[v] is None or nd<dist[v]:
                        dist[v]=nd;path[v]=(u,slot);heappush(queue,(nd,v))
            if dist[sink] is None or dist[sink]+potentials[sink]-potentials[source]>=0:break
            for i,d in enumerate(dist):
                if d is not None:potentials[i]+=d
            v=sink
            while v!=source:
                u,s=path[v];edge=self.adj[u][s]
                edge[2]-=1;self.adj[v][edge[1]][2]+=1;v=u


def select(permutation,b,weights=None):
    """Return remote source IDs of maximum total nonnegative weight with width at most b."""
    n=len(permutation)
    require(sorted(permutation)==list(range(n)) and b>=0,'invalid ordered stream')
    if not n or not b:return set()
    weights=[1]*n if weights is None else weights
    require(len(weights)==n and all(type(v) is int and v>=0 for v in weights),'invalid tuple weights')
    tails=Tails()
    for rank in permutation:tails.insert(rank)
    if len(tails.items)<=b:return set(range(n))
    graph=Network();source=graph.node()
    # Every segment node points forward to a later version's aggregate, never back in source time.
    child={};taken=[];exits=[];height=(n-1).bit_length();width=1<<height;root=None
    def earlier(v,start,size,stop):
        if v is None or stop<=start:return
        if start+size<=stop:
            yield v
        else:
            l,r=child[v];half=size//2
            yield from earlier(l,start,half,stop)
            yield from earlier(r,start+half,half,stop)
    def insert(old,start,size,rank,leaf):
        if size==1:return leaf
        l,r=child[old] if old is not None else (None,None)
        half=size//2
        if rank<start+half:l=insert(l,start,half,rank,leaf)
        else:r=insert(r,start+half,half,rank,leaf)
        v=graph.node();child[v]=(l,r)
        if l is not None:graph.arc(l,v,b)
        if r is not None:graph.arc(r,v,b)
        return v
    for rank,weight in zip(permutation,weights,strict=True):
        enter=graph.node();leave=graph.node();graph.arc(source,enter,1)
        for old in earlier(root,0,width,rank):graph.arc(old,enter,1)
        taken.append(graph.arc(enter,leave,1,-weight));exits.append(leave)
        root=insert(root,0,width,rank,leave)
    sink=graph.node()
    for v in exits:graph.arc(v,sink,1)
    graph.flows(source,sink,b)
    return {i for i,edge in enumerate(taken) if edge[2]==0}


def allocation(permutations,slots):
    """Exact minimum largest one-stage width for disjoint streams sharing a fixed total exception allowance."""
    require(type(slots) is int and slots>=0,'invalid total cache slots')
    if slots>=sum(map(len,permutations)):return 0,list(map(len,permutations))
    if not slots:
        width=0
        for v in permutations:
            tails=Tails()
            for value in v:tails.insert(value)
            width=max(width,len(tails.items))
        return width,[0]*len(permutations)
    shapes=[greene(v,len(v)) for v in permutations]
    missing=[len(v) for v in permutations]
    allowed=min(slots,sum(missing));w=0
    while sum(missing)>allowed:
        for j,shape in enumerate(shapes):
            if w<len(shape):missing[j]-=shape[w]
        w+=1
    # Any additional local exceptions preserve the width guarantee.
    spare=allowed-sum(missing)
    for j,v in enumerate(permutations):
        extra=min(spare,len(v)-missing[j])
        missing[j]+=extra;spare-=extra
    return w,missing


def budgeted(permutation,slots):
    """Choose exactly the allowed number of exceptions, and minimize the resulting remote width."""
    n=len(permutation);width,counts=allocation([permutation],slots)
    keep=n-counts[0]
    if not keep:return set(),0
    chosen=select(permutation,width)
    # All subsets of a b-chain union are still b-chain unions.
    return set(sorted(chosen)[:keep]),width
