"""Construct and independently certify unit-cost covers for native one-hash dependencies."""

from collections import Counter,deque
from functools import lru_cache
from heapq import heapify,heappop,heappush


def _components(adj):
    colors={}
    for root in sorted(adj):
        if root in colors or not adj[root]:
            continue
        colors[root]=0
        todo=[root];sides=[[root],[]];odd=False
        while todo:
            u=todo.pop()
            for v in adj[u]:
                if v not in colors:
                    colors[v]=1-colors[u];sides[colors[v]].append(v);todo.append(v)
                elif colors[v]==colors[u]:
                    odd=True
        yield sides,odd


def _compiled_matching(neighbors,left):
    try:
        import numpy as np
        from scipy.sparse import csr_matrix
        from scipy.sparse.csgraph import maximum_bipartite_matching
    except ImportError:
        return None
    right=sorted({v for u in left for v in neighbors[u]})
    ix={v:i for i,v in enumerate(right)}
    stops=[0];indices=[]
    for u in left:
        indices.extend(ix[v] for v in sorted(neighbors[u]))
        stops.append(len(indices))
    if not right:return {}
    g=csr_matrix((np.ones(len(indices),dtype=np.int8),np.asarray(indices,dtype=np.int32),
                  np.asarray(stops,dtype=np.int32)),shape=(len(left),len(right)))
    matched=maximum_bipartite_matching(g,perm_type='column')
    return {u:right[j] for u,j in zip(left,matched,strict=True) if j>=0}


def _matching(neighbors):
    left=sorted(neighbors)
    if len(left)>=48:
        chosen=_compiled_matching(neighbors,left)
        if chosen is not None:return chosen
    pair={};rev={}
    for first in left:
        todo=deque([first]);visited={first};parent={};end=None
        while todo and end is None:
            u=todo.popleft()
            for v in sorted(neighbors[u]):
                if v in parent:continue
                parent[v]=u
                if v not in rev:
                    end=v;break
                if rev[v] not in visited:
                    visited.add(rev[v]);todo.append(rev[v])
        while end is not None:
            u=parent[end]
            old=pair.get(u);pair[u]=end;rev[end]=u;end=old
    return pair


def _konig(neighbors):
    match=_matching(neighbors)
    rev={v:u for u,v in match.items()}
    reached=set(neighbors)-match.keys();right=set()
    todo=list(reached)
    while todo:
        u=todo.pop()
        for v in neighbors[u]:
            if match.get(u)==v or v in right:continue
            right.add(v)
            if v not in rev:
                raise RuntimeError('augmenting path in purported maximum bipartite matching')
            w=rev[v]
            if w not in reached:
                reached.add(w);todo.append(w)
    left=set(neighbors)-reached
    if len(left)+len(right)!=len(match):
        raise RuntimeError('bipartite matching and cover disagree')
    return left,right,match


def _induced(adj,vertices):
    vertices=set(vertices)
    return {v:adj[v]&vertices for v in vertices}


def _peel(graph,chosen,pack,stats):
    """Disjoint edge and triangle witnesses pay for each exact local reduction."""
    todo=deque(sorted(v for v,s in graph.items() if len(s)<=2))
    while todo:
        u=todo.popleft()
        if u not in graph:continue
        row=graph[u]
        if not row:
            del graph[u];continue
        if len(row)>2:continue
        peers=sorted(row)
        if len(peers)==2 and peers[1] not in graph[peers[0]]:continue
        pack.append([u,*peers]);chosen.update(peers)
        stats['leaf_reductions' if len(peers)==1 else 'triangle_reductions']+=1
        for v in [u,*peers]:
            for w in graph.pop(v):
                graph[w].remove(v)
                if len(graph[w])<=2:todo.append(w)


def _double_packing(match):
    """A double-cover matching decomposes into vertex-disjoint paths and cycles."""
    seen=set();blocks=[]
    starts=sorted(match.keys()-set(match.values()))
    for first in [*starts,*sorted(match)]:
        if first in seen:continue
        nodes=[];u=first
        while u not in seen:
            seen.add(u);nodes.append(u)
            if u not in match:break
            u=match[u]
        if u==first and len(nodes)%2:
            blocks.append(nodes)
        else:
            blocks.extend([[nodes[i],nodes[i+1]] for i in range(0,len(nodes)-1,2)])
    return blocks


def _packing_size(blocks):
    return sum((len(b)+1)//2 for b in blocks)


def _independent_cover(graph,reverse=False):
    degrees={u:len(ns) for u,ns in graph.items()}
    tie=-1 if reverse else 1
    heap=[(d,tie*u,u) for u,d in degrees.items()];heapify(heap)
    chosen=set()
    while heap:
        d,_,u=heappop(heap)
        if degrees.get(u)!=d:continue
        neighbors=[v for v in graph[u] if v in degrees]
        chosen.update(neighbors)
        del degrees[u]
        for v in neighbors:del degrees[v]
        for v in neighbors:
            for w in graph[v]:
                if w in degrees:
                    degrees[w]-=1;heappush(heap,(degrees[w],tie*w,w))
    return chosen


def _tighten(graph,chosen):
    chosen=set(chosen)
    for u in sorted(chosen,key=lambda v:(len(graph[v]),v)):
        if graph[u]<=chosen:chosen.remove(u)
    return chosen


def _small_cover(graph):
    names=sorted(graph);ix={u:i for i,u in enumerate(names)}
    neighborhood=[sum(1<<ix[v] for v in graph[u]) for u in names]
    @lru_cache(None)
    def solve(mask):
        best=-1;degree=0;remaining=mask
        while remaining:
            bit=remaining&-remaining;remaining-=bit;u=bit.bit_length()-1
            d=(neighborhood[u]&mask).bit_count()
            if d>degree:degree=d;best=u
        if not degree:return 0
        peers=neighborhood[best]&mask
        star=(1<<best)|peers
        without=peers|solve(mask&~star)
        if degree==1:return without
        with_u=(1<<best)|solve(mask&~(1<<best))
        return with_u if with_u.bit_count()<=without.bit_count() else without
    result=solve((1<<len(names))-1)
    return {v for i,v in enumerate(names) if result>>i&1}


def _small_lower(graph,names):
    """Independent branching lower check. At least one endpoint of any edge is selected."""
    ix={v:i for i,v in enumerate(names)}
    neighbors=[sum(1<<ix[w] for w in graph[v] if w in ix) for v in names]
    @lru_cache(None)
    def lower(mask):
        left=mask
        while left:
            u=left&-left;left-=u
            rest=neighbors[u.bit_length()-1]&mask
            if rest:
                v=rest&-rest
                return 1+min(lower(mask^u),lower(mask^v))
        return 0
    return lower((1<<len(names))-1)


def _check_graph(graph):
    for u,ns in graph.items():
        if type(u) is not int or u<0 or not isinstance(ns,(set,frozenset)):
            raise ValueError('expected nonnegative integer IDs and sets of neighbors')
        if any(v not in graph or u not in graph[v] for v in ns):
            raise ValueError('asymmetric graph')


def cover_graph(graph,*,small_limit=26):
    """Return a cover, checkable lower witnesses, and component statistics. Input is not mutated."""
    _check_graph(graph)
    if not 0<=small_limit<=28:raise ValueError('invalid exact small-component threshold')
    selected=set();pack=[];small=[];stats=Counter()
    loops={v for v,ns in graph.items() if v in ns}
    clean=_induced(graph,graph.keys()-loops) if loops else graph
    selected.update(loops);pack.extend([[v] for v in sorted(loops)])

    def bipartite(adj,sides):
        left,right,matching=_konig({u:adj[u] for u in sides[0]})
        selected.update(left|right);pack.extend([[a,b] for a,b in sorted(matching.items())])
        stats['bipartite_matching_edges']+=len(matching)

    jobs=[]
    for sides,odd in _components(clean):
        stats['odd_components' if odd else 'bipartite_components']+=1
        if odd:jobs.append(_induced(clean,sides[0]+sides[1]))
        else:bipartite(clean,sides)
    while jobs:
        work=jobs.pop()
        _peel(work,selected,pack,stats)
        for sides,odd in _components(work):
            if not odd:
                bipartite(work,sides);continue
            core=_induced(work,sides[0]+sides[1])
            left,right,doubled=_konig(core)
            ones=left&right
            if ones:
                zero=core.keys()-(left|right)
                crown=_matching({u:core[u]&zero for u in ones})
                if len(crown)!=len(ones) or any(not core[v]<=ones for v in zero):
                    raise RuntimeError('incomplete double-cover persistency witness')
                selected.update(ones);pack.extend([[a,b] for a,b in sorted(crown.items())])
                stats['persistency_pairs']+=len(crown)
                jobs.append(_induced(core,left^right));continue
            # Keep the strongest of a disjoint odd-cycle packing and an
            # ordinary matching across the BFS coloring's opposite sides.
            blocks=_double_packing(doubled)
            right_side=set(sides[1])
            cross={v:core[v]&right_side for v in sides[0]}
            a,b,matched=_konig(cross)
            if len(matched)>_packing_size(blocks):
                blocks=[[u,v] for u,v in matched.items()]
            opts=[_independent_cover(core),_independent_cover(core,True)]
            reverse_cross={v:core[v]-right_side for v in sides[1]}
            al,br,_=_konig(reverse_cross)
            for base in (a|b,al|br):
                rest=_induced(core,core.keys()-base)
                opts.append(_tighten(core,base|_independent_cover(rest)))
            ub=min(opts,key=lambda v:(len(v),sorted(v)))
            bound=_packing_size(blocks)
            if len(ub)>bound and len(core)<=small_limit:
                exact=_small_cover(core)
                selected.update(exact);small.append([sorted(core),len(exact)])
                stats['small_exact_components']+=1
            else:
                selected.update(ub);pack.extend(blocks)
                stats['packed_odd_components']+=1
                stats['unclosed_components']+=int(len(ub)>bound)
                stats['largest_unclosed']=max(stats['largest_unclosed'],len(core) if len(ub)>bound else 0)
    certificate={'packing':pack,'small':small,'small_limit':small_limit}
    result=verify_cover(graph,selected,certificate)
    stats['forced_loops']=len(loops)
    return selected,certificate,{**result,**stats}


def verify_cover(graph,selected,certificate):
    """Verify the actual cover and a lower bound without trusting the matching or LP solver."""
    _check_graph(graph)
    chosen=set(selected)
    if not chosen<=graph.keys() or any(u not in chosen and not ns<=chosen for u,ns in graph.items()):
        raise ValueError('added words do not cover every remaining dependency')
    used=set();lower=0;matching=0;cycles=0
    def take(block):
        members=set(block)
        if len(members)!=len(block) or members&used or not members<=graph.keys():
            raise ValueError('invalid or overlapping lower-bound blocks')
        used.update(members)
    for block in certificate['packing']:
        take(block)
        n=len(block)
        if n==2:
            if block[1] not in graph[block[0]]:raise ValueError('nonedge in the matching')
            matching+=1
        else:
            if n%2!=1 or any(block[(j+1)%n] not in graph[v] for j,v in enumerate(block)):
                raise ValueError('invalid odd cycle in lower-bound certificate')
            cycles+=int(n>1)
        lower+=(n+1)//2
    for block,k in certificate['small']:
        take(block)
        if len(block)>28 or k!=_small_lower(graph,block):
            raise ValueError('incorrect independent induced-subgraph optimum')
        lower+=k
    if not lower<=len(chosen)<=2*lower:
        raise ValueError('unsound claimed factor-two cover enclosure')
    return dict(lower=lower,upper=len(chosen),exact=lower==len(chosen),matching_edges=matching,
                odd_cycle_blocks=cycles,small_exact_blocks=len(certificate['small']))
