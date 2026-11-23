"""Separate paid native path prefixes and solve the remaining selectable subtree components."""

from collections import defaultdict,deque
from dataclasses import dataclass
from heapq import heappush,heappop

from rank_integer_flow import SparseClosure
from successor_path_archive import Selection


@dataclass
class Block:
    original: tuple
    weights: tuple
    parents: tuple
    owners: tuple
    edges: tuple
    points: dict
    colors: tuple


@dataclass
class Decomposition:
    fixed_words: int
    fixed_points: set
    paid_nodes: int
    blocks: list


def _lca(a,b,parents,height):
    while height[a]>height[b]:a=parents[a]
    while height[b]>height[a]:b=parents[b]
    while a!=b:a,b=parents[a],parents[b]
    return a


def separate(model):
    """Any hit of a same-tree pair pays its LCA. Remove that prefix before coloring."""
    parents=model.parents;weights=model.weights;n=len(parents)
    paid=[False]*n;height=[0]*n
    for i,p in enumerate(parents):
        if p is not None:height[i]=height[p]+1
    pairs=[]
    for g in model.groups:
        a=model.leaves[g[0]]
        if len(g)==1:paid[a]=True;continue
        b=model.leaves[g[1]]
        if g[0][0]==g[1][0]:paid[_lca(a,b,parents,height)]=True
        pairs.append((a,b))
    for i in reversed(range(n)):
        if paid[i] and parents[i] is not None:paid[parents[i]]=True
    for i,p in enumerate(parents):
        if weights[i]==0 and (p is None or paid[p]):paid[i]=True
    pairs=[(a,b) for a,b in pairs if not (paid[a] or paid[b])]
    active=[False]*n
    for a,b in pairs:active[a]=active[b]=True
    for i in reversed(range(n)):
        p=parents[i]
        if active[i] and p is not None and not paid[p]:active[p]=True
    owner=[-1]*n
    for i,p in enumerate(parents):
        if active[i]:owner[i]=i if p is None or paid[p] else owner[p]
    adjacency=defaultdict(dict)
    for a,b in pairs:
        u,v=owner[a],owner[b]
        if u==v:raise AssertionError('unpaid pair stayed inside one component of the native tree')
        adjacency[u][v]=adjacency[u].get(v,0)+1
        adjacency[v][u]=adjacency[v].get(u,0)+1
    component={};color={};count=0
    for u in sorted(adjacency):
        if u in component:continue
        queue=deque([u]);component[u]=count;color[u]=0
        while queue:
            v=queue.popleft()
            for z in adjacency[v]:
                if z not in component:
                    component[z]=count;color[z]=1-color[v];queue.append(z)
        count+=1
    # On a nonbipartite graph a local color flip that strictly reduces the
    # number of monochromatic input pairs shrinks the number of branch decisions.
    todo=deque(sorted(adjacency));queued=set(todo)
    while todo:
        u=todo.popleft();queued.remove(u)
        balance=sum(w if color[v]==color[u] else -w for v,w in adjacency[u].items())
        if balance>0:
            color[u]^=1
            for v in adjacency[u]:
                if v not in queued:todo.append(v);queued.add(v)
    nodes=[[] for _ in range(count)];edges=[[] for _ in range(count)]
    for i,on in enumerate(active):
        if on:nodes[component[owner[i]]].append(i)
    for a,b in pairs:edges[component[owner[a]]].append((a,b))
    points={i:p for p,i in model.leaves.items()}
    blocks=[]
    for ids,es in zip(nodes,edges,strict=True):
        local={v:i for i,v in enumerate(ids)}
        blocks.append(Block(tuple(ids),tuple(weights[v] for v in ids),
            tuple(local.get(parents[v],-1) for v in ids),tuple(owner[v] for v in ids),
            tuple((local[a],local[b]) for a,b in es),
            {local[i]:points[i] for i in ids if i in points},tuple(color[owner[v]] for v in ids)))
    return Decomposition(sum(w for w,a in zip(weights,paid,strict=True) if a),
                         {p for p,i in model.leaves.items() if paid[i]},sum(paid),blocks)


def value(block,selected):
    touched=set()
    for v in selected:
        while v>=0 and v not in touched:
            touched.add(v);v=block.parents[v]
    return sum(block.weights[v] for v in touched)


def _prune(block,chosen,backward):
    chosen=set(chosen);neighbors=defaultdict(list)
    for a,b in block.edges:
        neighbors[a].append(b);neighbors[b].append(a)
    for a in sorted(chosen,reverse=backward):
        if all(b in chosen for b in neighbors[a]):chosen.remove(a)
    return chosen


def relaxation(block):
    n=len(block.weights);graph=SparseClosure()
    for w in block.weights:graph.node(w)
    for w in block.weights:graph.node(-w)
    for v,p in enumerate(block.parents):
        if p>=0:graph.arcs.extend(((v,p),(n+p,n+v)))
    for a,b in block.edges:graph.arcs.extend(((n+a,b),(n+b,a)))
    v,cut=graph.solve(())
    rounded={i for i in block.points if cut[i] or not cut[n+i]}
    return sum(block.weights)+v,rounded


def _flipped(block):
    graph=SparseClosure();colors=block.colors
    for w,c in zip(block.weights,colors,strict=True):graph.node(-w if c else w)
    for v,p in enumerate(block.parents):
        if p>=0:graph.arcs.append((p,v) if colors[v] else (v,p))
    unpaid=[]
    for a,b in block.edges:
        if colors[a]==colors[b]:unpaid.append((a,b))
        else:graph.arcs.append((a,b) if colors[a] else (b,a))
    constant=sum(w for w,c in zip(block.weights,colors,strict=True) if c)
    return graph,constant,unpaid


def _chains(block):
    neighbors=defaultdict(list)
    for a,b in block.edges:
        neighbors[a].append(b);neighbors[b].append(a)
    seen=set();result=[]
    for v in sorted(neighbors):
        if v in seen:continue
        part=[];stack=[v];seen.add(v)
        while stack:
            x=stack.pop();part.append(x)
            for y in neighbors[x]:
                if y not in seen:seen.add(y);stack.append(y)
        ends=[x for x in part if len(neighbors[x])==1]
        if len(ends)!=2 or any(len(neighbors[x])>2 for x in part):continue
        if len({block.owners[x] for x in part})!=len(part):continue
        order=[];previous=-1;current=ends[0]
        while current>=0:
            order.append(current)
            later=next((y for y in neighbors[current] if y!=previous),-1)
            previous,current=current,later
        result.append(order)
    return result


def _polish(block,initial,chains,reverse=False,sweeps=8):
    """Exact individual weighted path cover while every other demand chain is held fixed."""
    selected=set(initial)
    paths={}
    for v in block.points:
        p=v;nodes=[]
        while p>=0:nodes.append(p);p=block.parents[p]
        paths[v]=nodes
    counts=[0]*len(block.weights)
    for v in selected:
        for p in paths[v]:counts[p]+=1
    ordered=list(reversed(chains)) if reverse else list(chains)
    for _ in range(sweeps):
        changed=False
        for seq in ordered:
            previous=selected.intersection(seq)
            for v in previous:
                for p in paths[v]:counts[p]-=1
            costs=[sum(block.weights[p] for p in paths[v] if not counts[p]) for v in seq]
            # The lexicographic costs minimize new native words and then stops.
            z=(0,0);o=(costs[0],1);take=[False]
            for w in costs[1:]:
                from_one=o<z
                prev=o if from_one else z
                z,o=o,(prev[0]+w,prev[1]+1);take.append(from_one)
            on=o<z;proposal=set()
            for i in range(len(seq)-1,-1,-1):
                if on:
                    proposal.add(seq[i]);on=take[i]
                else:on=True
            incumbent=(sum(w for v,w in zip(seq,costs,strict=True) if v in previous),len(previous))
            if min(z,o)<incumbent:
                selected.difference_update(previous);selected.update(proposal);changed=True
            else:proposal=previous
            for v in proposal:
                for p in paths[v]:counts[p]+=1
        if not changed:break
        ordered.reverse()
    return selected


def solve_block(block,seeds=(),*,exact_conflicts=8,branch_limit=16):
    graph,base,conflicts=_flipped(block);n=len(block.weights)
    def cut(fixed):
        graph.fixed=[(v,not block.colors[v]) for v in fixed]
        paid,side=graph.solve(())
        return base+paid,{v for v in block.points if bool(side[v])!=bool(block.colors[v])}
    if not conflicts:
        best,points=cut(())
        assert value(block,points)==best
        return points,best,2*best,dict(bipartite=True,flow_calls=1,conflicts=0,lp_twice=2*best,chains=0)
    twice,rounded=relaxation(block)
    choices=[_prune(block,rounded,False),_prune(block,rounded,True),
             {a for a,_ in block.edges},{b for _,b in block.edges}]
    for seed in seeds:
        local={v for v,p in block.points.items() if p in seed}
        if all(a in local or b in local for a,b in block.edges):choices.append(local)
    def priority(s):return value(block,s),len(s),tuple(sorted(s))
    chains=_chains(block);ordered=sorted(choices,key=priority)
    best=ordered[0];best_cost=value(block,best)
    seen=set()
    for i,x in enumerate(ordered):
        identity=frozenset(x)
        if identity in seen:continue
        seen.add(identity)
        candidate=_polish(block,x,chains,reverse=i%2==1) if chains else x
        if priority(candidate)<priority(best):best=candidate;best_cost=value(block,best)
    root_lower=(twice+1)//2;queue=[(root_lower,(),0)];calls=1
    # Each branch permanently hits a violated monochromatic pair. Bounding
    # the number of such pairs gives a finite exact search parameter.
    limit=2**(len(conflicts)+1) if len(conflicts)<=exact_conflicts else max(1,branch_limit)
    while queue and calls<=limit:
        lower,fixed,_=heappop(queue)
        if lower>=best_cost:continue
        score,chosen=cut(fixed);calls+=1;lower=max(score,lower)
        if lower>=best_cost:continue
        missed=next(((a,b) for a,b in conflicts if a not in chosen and b not in chosen),None)
        if missed is None:
            best,best_cost=chosen,score
            continue
        for v in missed:
            heappush(queue,(lower,(*fixed,v),v))
    lower=min(best_cost,queue[0][0]) if queue else best_cost
    assert all(a in best or b in best for a,b in block.edges) and lower<=best_cost
    return best,best_cost,2*lower,dict(bipartite=False,flow_calls=calls,conflicts=len(conflicts),
                                     lp_twice=twice,chains=len(chains))


def solve(model,*,seeds=(),exact_conflicts=8,branch_limit=16):
    decomposition=separate(model);points=set(decomposition.fixed_points)
    total=decomposition.fixed_words;twice=2*total;reports=[]
    for block in decomposition.blocks:
        winners,cost,lb,stats=solve_block(block,seeds,exact_conflicts=exact_conflicts,branch_limit=branch_limit)
        points.update(block.points[i] for i in winners)
        total+=cost;twice+=lb
        reports.append(dict(nodes=len(block.weights),subtrees=len(set(block.owners)),demands=len(block.edges),
                            words=cost,twice_lower=lb,**stats))
    if model.cost(points)!=total or any(not points.intersection(g) for g in model.groups):
        raise AssertionError('component answer disagrees with the original native path forest')
    return Selection(points,total,twice,len(model.parents),len(model.groups)),dict(
        fixed_words=decomposition.fixed_words,paid_nodes=decomposition.paid_nodes,components=reports,
        strengthened_lp_twice=2*decomposition.fixed_words+sum(x['lp_twice'] for x in reports))
