"""Exact joint placement on the one global forest of complete RFC blocks across genuine earlier cutoffs."""

from functools import lru_cache
from numbers import Rational
from packed_digit_runs import require


def forest_problem(jobs,prepaid=()):
    """Compile the uncontrollable right-fringe demand from native edge rates into the perfect-block forest."""
    prepaid=set(prepaid)
    children=jobs.child;n=len(children)
    aligned=[False]*n;parent=[-1]*n;external=jobs.base.copy()
    for u,cs in enumerate(children):
        aligned[u]=not cs or (aligned[cs[0]] and aligned[cs[1]] and jobs.size[cs[0]]==jobs.size[cs[1]])
        if aligned[u]:
            for v in cs:
                require(parent[v]<0,"a complete native block has two complete parents")
                parent[v]=u
    fixed=0
    for u in reversed(range(n)):
        if not aligned[u]:
            require(parent[u]<0,"imperfect child of a complete block")
            if u not in prepaid:
                fixed+=external[u]*jobs.weights[u]
                for v in children[u]:external[v]+=external[u]
    potential=external.copy()
    for u in reversed(range(n)):
        if aligned[u]:
            for v in children[u]:potential[v]+=potential[u]
    roots=[v for v in range(n) if aligned[v] and parent[v]<0]
    return aligned,parent,roots,potential,fixed


def optimum(jobs,budget,*,leaves=True,prepaid=()):
    """Return optimal expected native work and a feasible placement. Python reference for small budgets."""
    require(type(budget) is int and budget>=0,"invalid historical aligned-word budget")
    prepaid=set(prepaid)
    aligned,parent,roots,p,fixed=forest_problem(jobs,prepaid)
    sizes=[0]*len(parent)
    for v,cs in enumerate(jobs.child):
        if aligned[v]:sizes[v]=int((leaves or bool(cs)) and v not in prepaid)+sum(sizes[c] for c in cs)
    choices={}
    def combine(a,b):
        n=min(budget,len(a)+len(b)-2)
        values=[None]*(n+1);splits=[0]*(n+1)
        for i,x in enumerate(a):
            for j,y in enumerate(b[:n-i+1]):
                val=x+y
                if values[i+j] is None or val<values[i+j]:
                    values[i+j]=val;splits[i+j]=i
        return values,splits
    @lru_cache(None)
    def solve(v,anchor):
        w=jobs.weights[v]*(p[v]-(p[anchor] if anchor>=0 else 0))
        cs=jobs.child[v]
        if cs:
            raw,left=combine(solve(cs[0],anchor),solve(cs[1],anchor))
            buy,left_buy=combine(solve(cs[0],v),solve(cs[1],v))
        else:raw,left,buy,left_buy=[0],[0],[0],[0]
        best=[];actions=[]
        paid=int(v not in prepaid)
        for b in range(min(budget,sizes[v])+1):
            before=w+raw[b] if b<len(raw) and paid else None
            after=buy[b-paid] if (not paid or leaves or cs) and b>=paid and b-paid<len(buy) else None
            if before is not None and (after is None or before<=after):
                best.append(before);actions.append((False,left[b]))
            else:
                require(after is not None,"infeasible original tree DP")
                best.append(after);actions.append((True,left_buy[b-paid]))
        choices[v,anchor]=actions
        return best
    current=[0];old_splits=[]
    for root in roots:
        current,split=combine(current,solve(root,-1));old_splits.append(split)
    k=min(range(len(current)),key=current.__getitem__);min_cost=current[k]+fixed
    selected=set();todo=[]
    for root,splits in zip(reversed(roots),reversed(old_splits),strict=True):
        before=splits[k];todo.append((root,-1,k-before));k=before
    while todo:
        v,a,k=todo.pop();buy,left=choices[v,a][k]
        if buy:
            a=v
            if v not in prepaid:selected.add(v);k-=1
        if jobs.child[v]:
            x,y=jobs.child[v];todo.extend(((x,a,left),(y,a,k-left)))
    exact=jobs.cost(selected|prepaid)
    require(len(selected)<=budget and all(aligned[i] for i in selected),"infeasible historical cache")
    if isinstance(exact,Rational) and isinstance(min_cost,Rational):
        require(exact==min_cost,"different exact hard-quota optimum on native re-evaluation")
    else:
        require(abs(exact-min_cost)<=1e-8*max(1,abs(exact)),"different historical cache work on re-evaluation")
    return exact,selected
