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
    return _priced_half(block,block.weights)


def _priced_half(block,prices):
    n=len(block.weights);graph=SparseClosure()
    for w in prices:graph.node(w)
    for w in prices:graph.node(-w)
    for v,p in enumerate(block.parents):
        if p>=0:graph.arcs.extend(((v,p),(n+p,n+v)))
    for a,b in block.edges:graph.arcs.extend(((n+a,b),(n+b,a)))
    v,cut=graph.solve(())
    rounded={i for i in block.points if cut[i] or not cut[n+i]}
    return sum(prices)+v,rounded


def odd_cycles(block,limit):
    """Lift each real pair to two ancestor nodes. Every odd cycle requires a majority of its nodes."""
    from random import Random
    height=[]
    for p in block.parents:height.append(0 if p<0 else height[p]+1)
    inequalities={}
    rng=Random(73021)
    for level in range(min(max(height)+1,6)):
        representative=[]
        for v,p in enumerate(block.parents):
            representative.append(v if height[v]<=level else representative[p])
        adjacency=defaultdict(set)
        for x,y in block.edges:
            u,v=representative[x],representative[y]
            if u==v:raise AssertionError('overlapping paid path contraction')
            adjacency[u].add(v);adjacency[v].add(u)
        def add(path):
            key=tuple(sorted(path))
            if len(key)%2!=1 or len(set(key))!=len(key):raise AssertionError('invalid lifted odd cycle')
            if key not in inequalities:
                assert all(b in adjacency[a] for a,b in zip(path,path[1:]+path[:1]))
                inequalities[key]=tuple(path)
        for u,ns in adjacency.items():
            for v in ns:
                if u<v:
                    for z in ns.intersection(adjacency[v]):
                        if v<z:add([u,v,z])
        nodes=sorted(adjacency,key=lambda v:(-len(adjacency[v]),v))
        for pass_id in range(5):
            if pass_id:rng.shuffle(nodes)
            tree={};depth={}
            for first in nodes:
                if first in tree:continue
                tree[first]=-1;depth[first]=0;queue=deque([first])
                while queue:
                    u=queue.popleft()
                    for v in adjacency[u]:
                        if v not in tree:
                            tree[v]=u;depth[v]=depth[u]+1;queue.append(v)
                        elif u<v and not (depth[u]-depth[v])%2:
                            # A BFS same-parity edge joins vertices of equal depth.
                            a,b=u,v;left=[];right=[]
                            while a!=b and len(left)<8:
                                left.append(a);right.append(b);a=tree[a];b=tree[b]
                            if a==b:add([*left,a,*reversed(right)])
    return [inequalities[k] for k in sorted(inequalities,key=lambda k:(len(k),k))[:limit]]


def _cycle_rows(block,cycles):
    import numpy as np
    from scipy.sparse import coo_matrix
    rows=[];cols=[];values=[];limits=[]
    def row(ids,weights,bound):
        rows.extend([len(limits)]*len(ids));cols.extend(ids);values.extend(weights);limits.append(bound)
    for v,p in enumerate(block.parents):
        if p>=0:row((v,p),(1,-1),0)
    for a,b in block.edges:row((a,b),(-1,-1),-1)
    for cycle in cycles:row(cycle,[-1]*len(cycle),-((len(cycle)+1)//2))
    return (coo_matrix((values,(rows,cols)),shape=(len(limits),len(block.weights))).tocsr(),np.asarray(limits))


def cycle_bound(block,cycles,seconds=30):
    """Use numerical duals only to find multipliers; a separate integral mincut checks the bound."""
    if not cycles:return 0,[],{}
    from scipy.optimize import linprog
    a,b=_cycle_rows(block,cycles)
    ans=linprog(block.weights,A_ub=a,b_ub=b,bounds=(0,1),method='highs-ipm',options={'time_limit':seconds})
    if not ans.success:return 0,[],dict(cycles=len(cycles),lp_status=int(ans.status))
    scale=1024
    weights=[scale*w for w in block.weights];offset=0;cert=[]
    for terms,dual in zip(cycles,ans.ineqlin.marginals[-len(cycles):],strict=True):
        mu=max(0,round(-float(dual)*scale))
        if not mu:continue
        offset+=mu*((len(terms)+1)//2)
        for v in terms:weights[v]-=mu
        cert.append([mu,terms])
    numerator,_=_priced_half(block,weights);numerator+=2*offset
    bound=-((-numerator)//(2*scale))
    candidate={v for v in block.points if ans.x[v]>=0.5-1e-8}
    for x,y in block.edges:
        if x not in candidate and y not in candidate:candidate.add(x)
    return bound,candidate,dict(cycles=len(cycles),lp_status=0,dual_scale=scale,
        certified_numerator=numerator,certified_denominator=2*scale,multipliers=cert)


def verify_cycle_prices(block,certificate):
    """Independently verify each asserted ancestor-pair edge and recompute the exact integer lower bound."""
    scale=certificate['dual_scale'];prices=[scale*w for w in block.weights];offset=0
    if type(scale) is not int or scale<=0:raise ValueError('invalid native price scale')
    required=set()
    for mu,cycle in certificate['multipliers']:
        if (type(mu) is not int or mu<=0 or len(cycle)<3 or len(cycle)%2==0 or len(set(cycle))!=len(cycle)
                or any(type(v) is not int or not 0<=v<len(prices) for v in cycle)):
            raise ValueError('invalid odd-cycle price')
        for i,v in enumerate(cycle):
            prices[v]-=mu
            u=cycle[i-1];required.add((min(u,v),max(u,v)))
        offset+=mu*((len(cycle)+1)//2)
    paths=_paths(block)
    for a,b in block.edges:
        for v in paths[a]:
            for u in paths[b]:required.discard((min(u,v),max(u,v)))
    if required:raise ValueError('cycle includes an unlicensed pair of native ancestors')
    twice,_=_priced_half(block,prices);num=twice+2*offset
    if (num,2*scale)!=(certificate['certified_numerator'],certificate['certified_denominator']):
        raise ValueError('incorrect integral flow certificate')
    return -((-num)//(2*scale))


def _mip_candidate(block,graph,constant,conflicts,incumbent,seconds):
    """Only a cover of same-color pairs needs integer variables; every candidate is recovered by exact mincut."""
    import numpy as np
    from scipy.optimize import Bounds,LinearConstraint,milp
    from scipy.sparse import vstack,csr_matrix
    adj=defaultdict(set)
    for v,u in conflicts:adj[v].add(u);adj[u].add(v)
    marked=set()
    while adj:
        v=max(adj,key=lambda v:len(adj[v]));marked.add(v)
        for u in adj.pop(v):
            adj[u].discard(v)
            if not adj[u]:del adj[u]
    n=len(block.weights);integral=np.zeros(n);integral[list(marked)]=1
    direction=np.zeros(n);direction[list(marked-incumbent)]=1;direction[list(marked&incumbent)]=-1
    costs=np.asarray(block.weights);matrix,rhs=_cycle_rows(block,[])
    a=vstack((matrix,csr_matrix(direction),csr_matrix(costs)),format='csr')
    radius=min(40,len(marked))
    b=np.append(rhs,[radius-len(marked&incumbent),value(block,incumbent)-1])
    result=milp(costs,integrality=integral,bounds=Bounds(np.zeros(n),np.ones(n)),
                constraints=LinearConstraint(a,-np.inf,b),options={'time_limit':seconds,'mip_rel_gap':0.0})
    info=dict(marked=len(marked),radius=radius,status=int(result.status),seconds=seconds)
    if result.x is None:return incumbent,info
    fixed={v:bool(result.x[v]>=.5) for v in marked}
    if any(abs(result.x[v]-int(flag))>1e-5 for v,flag in fixed.items()):return incumbent,info
    for v,u in conflicts:
        if fixed.get(v) or fixed.get(u):continue
        if v in fixed and u in fixed:return incumbent,info
        fixed[u if v in fixed else v]=True
    graph.fixed=[(v,x!=bool(block.colors[v])) for v,x in fixed.items()]
    total,side=graph.solve(())
    chosen={v for v in block.points if bool(side[v])!=bool(block.colors[v])}
    if not all(v in chosen or u in chosen for v,u in block.edges) or value(block,chosen)!=total+constant:
        raise AssertionError('integer closure failed to recover a valid neighborhood selection')
    info['checked_words']=total+constant
    return chosen,info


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


def _joint_response(block,paths,counts,cohort):
    """Exact conditional sweep on live tracks in native order. State records last unselected endpoints."""
    events=defaultdict(list);ends=defaultdict(int);factor=1+sum(map(len,cohort))
    busy=[];free=[];next_slot=0
    for seq in sorted(cohort,key=lambda s:block.owners[s[0]]):
        first,last=block.owners[seq[0]],block.owners[seq[-1]]
        while busy and busy[0][0]<first:heappush(free,heappop(busy)[1])
        if free:slot=heappop(free)
        else:slot=next_slot;next_slot+=1
        bit=1<<slot;heappush(busy,(last,slot))
        for v in seq:events[block.owners[v]].append((bit,v))
        ends[last]|=bit
    ordered=sorted(events);best={0:0};back=[]
    for owner in ordered:
        terms=events[owner];used=sum(b for b,_ in terms);choices=[]
        for flags in range(1<<len(terms)):
            active=0;edges=set()
            for i,(mask,v) in enumerate(terms):
                if flags>>i&1:active|=mask;edges.update(paths[v])
            cost=factor*sum(block.weights[p] for p in edges if not counts[p])+active.bit_count()
            choices.append((active,used^active,cost))
        new={};previous={}
        for old,prior in best.items():
            for active,missed,cost in choices:
                if old&missed:continue
                q=(old&~used)|(missed&~ends[owner]);v=prior+cost
                if q not in new or v<new[q]:new[q]=v;previous[q]=(old,active)
        best=new;back.append(previous)
    state=0;score=best[0];selected=set()
    for owner,previous in zip(reversed(ordered),reversed(back),strict=True):
        state,active=previous[state]
        selected.update(v for mask,v in events[owner] if active&mask)
    return selected,score//factor


def _ordered(block,chains):
    seqs=[]
    for seq in chains:
        owners=[block.owners[v] for v in seq]
        if owners==sorted(owners):seqs.append(seq)
        elif owners==sorted(owners,reverse=True):seqs.append(seq[::-1])
    return seqs


def live_width(block,seqs):
    starts=defaultdict(int);ends=defaultdict(int)
    for seq in seqs:
        starts[block.owners[seq[0]]]+=1;ends[block.owners[seq[-1]]]+=1
    active=peak=0
    for i in sorted(set(starts)|set(ends)):
        active+=starts[i];peak=max(active,peak);active-=ends[i]
    return peak


def _paths(block):
    paths={}
    for v in block.points:
        p=v;route=[]
        while p>=0:route.append(p);p=block.parents[p]
        paths[v]=tuple(route)
    return paths


def _pair_polish(block,initial,seqs,sweeps):
    from random import Random
    if len(seqs)<2:return set(initial)
    parts=defaultdict(list)
    for j,seq in enumerate(seqs):
        for v in seq:parts[block.owners[v]].append(j)
    contacts=defaultdict(int)
    for owners in parts.values():
        for i,a in enumerate(owners):
            for b in owners[:i]:contacts[min(a,b),max(a,b)]+=1
    paths=_paths(block);counts=[0]*len(block.weights);selected=set(initial)
    for v in selected:
        for p in paths[v]:counts[p]+=1
    rng=Random(80139);attempts=defaultdict(int)
    for _ in range(sweeps):
        taken=set()
        options=sorted((attempts[a,b],-w,rng.random(),a,b) for (a,b),w in contacts.items())
        for _,_,_,a,b in options:
            if a in taken or b in taken:continue
            taken.update((a,b));attempts[a,b]+=1
            cohort=(seqs[a],seqs[b]);old=selected.intersection(seqs[a]+seqs[b])
            old_edges=set()
            for v in old:
                for p in paths[v]:counts[p]-=1;old_edges.add(p)
            old_cost=sum(block.weights[p] for p in old_edges if not counts[p])
            proposal,cost=_joint_response(block,paths,counts,cohort)
            if (cost,len(proposal))<(old_cost,len(old)):
                selected.difference_update(old);selected.update(proposal)
            else:proposal=old
            for v in proposal:
                for p in paths[v]:counts[p]+=1
    return selected


def solve_block(block,seeds=(),*,exact_conflicts=8,branch_limit=16,cycle_limit=0,pair_sweeps=0,mip_seconds=0):
    graph,base,conflicts=_flipped(block)
    def cut(fixed):
        graph.fixed=[(v,not block.colors[v]) for v in fixed]
        paid,side=graph.solve(())
        return base+paid,{v for v in block.points if bool(side[v])!=bool(block.colors[v])}
    if not conflicts:
        best,points=cut(())
        assert value(block,points)==best
        return points,best,2*best,dict(bipartite=True,flow_calls=1,conflicts=0,lp_twice=2*best,chains=0)
    twice,rounded=relaxation(block)
    chains=_chains(block);ordered_chains=_ordered(block,chains);width=live_width(block,ordered_chains)
    complete=sum(map(len,ordered_chains))==len(block.points)
    if complete and width<=6:
        winners,cost=_joint_response(block,_paths(block),[0]*len(block.weights),ordered_chains)
        assert value(block,winners)==cost and all(x in winners or y in winners for x,y in block.edges)
        return winners,cost,2*cost,dict(bipartite=False,flow_calls=1,conflicts=len(conflicts),lp_twice=twice,
                                       chains=len(chains),live_width=width,exact_sweep=True)
    choices=[_prune(block,rounded,False),_prune(block,rounded,True),
             {a for a,_ in block.edges},{b for _,b in block.edges}]
    lifted=0;cut_report={}
    if cycle_limit and len(conflicts)>exact_conflicts:
        lifted,vertices,cut_report=cycle_bound(block,odd_cycles(block,cycle_limit))
        if vertices:choices.extend((_prune(block,vertices,False),_prune(block,vertices,True)))
    for seed in seeds:
        local={v for v,p in block.points.items() if p in seed}
        if all(a in local or b in local for a,b in block.edges):choices.append(local)
    def priority(s):return value(block,s),len(s),tuple(sorted(s))
    ordered=sorted(choices,key=priority)
    best=ordered[0];best_cost=value(block,best)
    seen=set()
    for i,x in enumerate(ordered):
        identity=frozenset(x)
        if identity in seen:continue
        seen.add(identity)
        candidate=_polish(block,x,chains,reverse=i%2==1) if chains else x
        if priority(candidate)<priority(best):best=candidate;best_cost=value(block,best)
    if pair_sweeps and len(chains)>1:
        candidate=_pair_polish(block,best,ordered_chains,pair_sweeps)
        candidate=_polish(block,candidate,chains)
        if priority(candidate)<priority(best):best=candidate;best_cost=value(block,best)
    mip={}
    if mip_seconds and len(conflicts)>exact_conflicts and max((twice+1)//2,lifted)<best_cost:
        candidate,mip=_mip_candidate(block,graph,base,conflicts,best,mip_seconds)
        candidate=_polish(block,candidate,chains)
        if pair_sweeps:candidate=_pair_polish(block,candidate,ordered_chains,pair_sweeps//2)
        if priority(candidate)<priority(best):best=candidate;best_cost=value(block,best)
    root_lower=max((twice+1)//2,lifted);queue=[(root_lower,(),0)];calls=1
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
                                     lp_twice=twice,chains=len(chains),live_width=width if complete else None,
                                     cycle_bound=cut_report,mip=mip)


def solve(model,*,seeds=(),exact_conflicts=8,branch_limit=16,cycle_limit=0,pair_sweeps=0,mip_seconds=0):
    decomposition=separate(model);points=set(decomposition.fixed_points)
    total=decomposition.fixed_words;twice=2*total;reports=[]
    for block in decomposition.blocks:
        winners,cost,lb,stats=solve_block(block,seeds,exact_conflicts=exact_conflicts,branch_limit=branch_limit,
                                         cycle_limit=cycle_limit,pair_sweeps=pair_sweeps,mip_seconds=mip_seconds)
        points.update(block.points[i] for i in winners)
        total+=cost;twice+=lb
        reports.append(dict(nodes=len(block.weights),subtrees=len(set(block.owners)),demands=len(block.edges),
                            words=cost,twice_lower=lb,**stats))
    if model.cost(points)!=total or any(not points.intersection(g) for g in model.groups):
        raise AssertionError('component answer disagrees with the original native path forest')
    return Selection(points,total,twice,len(model.parents),len(model.groups)),dict(
        fixed_words=decomposition.fixed_words,paid_nodes=decomposition.paid_nodes,components=reports,
        strengthened_lp_twice=2*decomposition.fixed_words+sum(x['lp_twice'] for x in reports))
