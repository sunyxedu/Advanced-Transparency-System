"""Determine all invariant incidences from public margins alone via interchangeable row/column types."""

from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict,deque
from itertools import accumulate
from packed_digit_runs import require


def rank_graph(graph):
    from scipy.sparse import csr_matrix
    from scipy.sparse.csgraph import connected_components
    import numpy as np
    starts=[0,*accumulate(map(len,graph))]
    edges=np.fromiter((v for a in graph for v in a),dtype=np.int64,count=starts[-1])
    g=csr_matrix((np.ones(len(edges),dtype=np.int8),edges,starts),shape=(len(graph),len(graph)))
    n,labels=connected_components(g,directed=True,connection='strong')
    arcs=[set() for _ in range(n)];degree=[0]*n
    for a,adj in enumerate(graph):
        i=labels[a]
        for b in adj:
            j=labels[b]
            if i!=j and j not in arcs[i]:
                arcs[i].add(j);degree[j]+=1
    queue=deque(i for i,d in enumerate(degree) if d==0);height=[1]*n
    while queue:
        i=queue.popleft()
        for j in arcs[i]:
            height[j]=max(height[j],height[i]+1);degree[j]-=1
            if not degree[j]:queue.append(j)
    return [height[i] for i in labels]


def types(scope):
    patterns=defaultdict(list)
    for k,pattern in scope.unknown.items():patterns[pattern].append(k)
    headers=sorted(patterns);bands=sorted({0,scope.n,*[x for a,b,_ in headers for x in (a,b)]})
    groups=[];representatives=[]
    for a,b in zip(bands,bands[1:]):
        block=defaultdict(list)
        for p in range(a,b):block[scope.cols[p]].append(p)
        for _,items in sorted(block.items(),key=lambda row:row[1][0]):
            groups.append(items);representatives.append(items[0])
    extents=[(bisect_left(representatives,a),bisect_left(representatives,b)) for a,b,_ in headers]
    return patterns,headers,groups,extents


def quotient(scope,*,max_pairs=None):
    from scipy.sparse import csr_matrix
    from scipy.sparse.csgraph import maximum_flow
    import numpy as np
    patterns,headers,groups,extents=types(scope)
    n=sum(b-a for a,b in extents)
    if max_pairs is not None and n>max_pairs:return None,dict(pairs=n)
    d=len(headers);m=len(groups);s=d+m;t=s+1;arcs={}
    pair={}
    for i,(a,b,r) in enumerate(headers):
        copies=len(patterns[a,b,r]);arcs[s,i]=copies*r
        l,h=extents[i]
        for j in range(l,h):
            full=copies*len(groups[j]);pair[i,j]=full
            cap=min(full,copies*r,len(groups[j])*scope.cols[groups[j][0]])
            if cap:arcs[i,d+j]=cap
    for j,items in enumerate(groups):
        arcs[d+j,t]=len(items)*scope.cols[items[0]]
    total=sum(scope.cols)
    # The compiled implementation has signed 32-bit flow storage. The fallback retains larger integers.
    if total<1<<30:
        src=[a for a,b in arcs];dst=[b for a,b in arcs]
        g=csr_matrix((np.array(list(arcs.values()),dtype=np.int64),(src,dst)),shape=(t+1,t+1))
        solved=maximum_flow(g,s,t,method='dinic')
        require(int(solved.flow_value)==total,'infeasible quotient margins')
        coo=solved.flow.tocoo()
        flow={(int(i),int(j)):int(x) for i,j,x in zip(coo.row,coo.col,coo.data,strict=True) if x>0}
    else:
        import networkx as nx
        g=nx.DiGraph();g.add_nodes_from(range(t+1))
        for (a,b),c in arcs.items():g.add_edge(a,b,capacity=c)
        value,routes=nx.maximum_flow(g,s,t)
        require(value==total,'infeasible wide quotient margins')
        flow={(a,b):c for a,v in routes.items() for b,c in v.items() if c>0}
    graph=[[] for _ in range(t-1)]
    for (i,j),full in pair.items():
        z=flow.get((i,d+j),0)
        if z<full:graph[i].append(d+j)
        if z:graph[d+j].append(i)
    level=rank_graph(graph)
    labels={k:level[i] for i,h in enumerate(headers) for k in patterns[h]}
    cols=[0]*scope.n
    for j,items in enumerate(groups):
        for p in items:cols[p]=level[d+j]
    return (labels,cols),dict(pairs=n,rows=d,columns=m,flow=total)


class Gale:
    """Strong complete-support control: tight sorted degree-prefix inequalities (Gale–Ryser)."""
    def __init__(self,r,c):
        self.n=len(c);hist=Counter(r.values());active=len(r)-hist[0]
        order=sorted(range(len(c)),key=lambda p:-c[p])
        self.first={};self.end={}
        for j,p in enumerate(order):
            self.first.setdefault(c[p],j);self.end[c[p]]=j+1
        self.tight=[0];cap=0;used=0
        for j,p in enumerate(order,1):
            cap+=active;used+=c[p];active-=hist[j]
            require(cap>=used,'infeasible sorted source degrees')
            if cap==used:self.tight.append(j)
        require(cap==used,'unequal total degrees')
        self.cols=c
        self.row={k:(self.tight[bisect_right(self.tight,x)-1],self.tight[bisect_left(self.tight,x)]) for k,x in r.items()}

    def cell(self,k,p):
        left,right=self.row[k];c=self.cols[p]
        one=self.first[c]<left;zero=self.end[c]>right
        require(not (one and zero),'incompatible invariant positions')
        return True if one else False if zero else None
