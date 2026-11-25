"""Exact direct-digest cache for a raw RFC suffix chain and a laminar repeated right frontier."""

from dataclasses import dataclass
from heapq import heappop,heappush

from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Solution:
    kept:frozenset
    certificate:tuple
    missing:tuple
    tree_edges:int
    augmentations:int


class Residual:
    def __init__(self,n):
        self.graph=[[] for _ in range(n)]

    def arc(self,src,dst,cost,capacity):
        require(src!=dst,"self loops should be dropped")
        forward=[dst,len(self.graph[dst]),cost,capacity]
        back=[src,len(self.graph[src]),-cost,0]
        self.graph[src].append(forward);self.graph[dst].append(back)
        return forward

    def transport(self,need,potential):
        augment=score=0
        while any(d>0 for d in need):
            distance=[None]*len(need);previous=[None]*len(need);heap=[]
            for i,d in enumerate(need):
                if d<0:distance[i]=0;heappush(heap,(0,i))
            while heap:
                dist,u=heappop(heap)
                if distance[u]!=dist:continue
                for j,(v,_,fee,cap) in enumerate(self.graph[u]):
                    if not cap:continue
                    reduced=fee+potential[u]-potential[v]
                    require(reduced>=0,"invalid potential in original-cost network")
                    next_dist=dist+reduced
                    if distance[v] is None or next_dist<distance[v]:
                        distance[v]=next_dist;previous[v]=(u,j);heappush(heap,(next_dist,v))
            require(all(v is not None for v in distance),"disconnected dual graph")
            sink=min((i for i,d in enumerate(need) if d>0),key=lambda i:(distance[i],i))
            for i,d in enumerate(distance):potential[i]+=d
            path=[];u=sink;amount=need[u]
            while previous[u] is not None:
                v,j=previous[u];arc=self.graph[v][j]
                path.append((v,j));amount=min(amount,arc[3]);u=v
            require(need[u]<0,"missing flow supply")
            amount=min(amount,-need[u])
            for v,j in path:
                w,rev,fee,cap=self.graph[v][j]
                require(cap>=amount,"insufficient residual capacity")
                self.graph[v][j][3]-=amount
                self.graph[w][rev][3]+=amount;score+=fee*amount
            need[u]+=amount;need[sink]-=amount;augment+=1
        require(not any(need),"unbalanced original-cost certificate")
        return score,augment


def solve(plan,budgets):
    E=len(plan.dates)
    require(len(budgets)==E and all(type(x)is int and x>=0 for x in budgets),"invalid raw restore budgets")
    potential=[0];edges=[]
    left=[0]*E;right=[0]*E
    tip=0
    for t in range(E):
        ids=plan.perfect_groups.get(t)
        if ids:
            new=len(potential);potential.append(potential[tip]-len(ids));edges.append((new,tip,ids))
            tip=new
        left[t]=tip
    for dates,ids in sorted(plan.suffix_dates.items(),key=lambda row:(-len(row[0]),row[0][0])):
        parent=right[dates[0]];new=len(potential)
        potential.append(potential[parent]+len(ids));edges.append((parent,new,ids))
        for i in dates:
            require(right[i]==parent,"non-laminar genuine right-edge content supports")
            right[i]=new
    require(len(edges)<=3*E,"too many different original lifetime sets")
    graph=Residual(len(potential));needs=[0]*len(potential)
    inf=len(edges)+1
    for u,v,ids in edges:
        graph.arc(u,v,len(ids),inf);graph.arc(v,u,0,inf)
        needs[u]+=1;needs[v]-=1
    active=plan.active_counts()
    date_arcs=[]
    for i,(u,v,a,b) in enumerate(zip(left,right,active,budgets,strict=True)):
        require(potential[v]-potential[u]==a,"different audited native mass on the date path")
        date_arcs.append(graph.arc(v,u,b-a,inf) if u!=v else None)
    score,augment=graph.transport(needs,potential)
    keep=set()
    for u,v,ids in edges:
        quantity=potential[v]-potential[u]
        require(0<=quantity<=len(ids),"invalid integral number of saved original words")
        keep.update(ids[:quantity])
    require(len(keep)==-score,"primal/dual native flow gap")
    prices=tuple(i for i,edge in enumerate(date_arcs) if edge is not None and edge[3]<inf)
    selected_dates=set(prices);last=max(prices,default=-1)
    cover=sum(len(ids) for first,ids in plan.perfect_groups.items() if first<=last)
    cover+=sum(len(ids) for dates,ids in plan.suffix_dates.items() if any(i in selected_dates for i in dates))
    require(cover-sum(budgets[i] for i in prices)==len(keep),"invalid original-date signed cardinality certificate")
    missing=plan.active_counts(keep)
    require(all(a<=b for a,b in zip(missing,budgets,strict=True)),"unmet original restore cap")
    return Solution(frozenset(keep),prices,tuple(missing),len(edges),augment)


def singleton_suffixes(plan,budgets):
    """O(E) after populations are grouped: each nonperfect content lives at one original cut."""
    E=len(plan.dates)
    require(len(budgets)==E and all(type(x)is int and x>=0 for x in budgets)
            and all(len(s)==1 for s in plan.suffix_dates),"unsupported singleton closure")
    current=permanent=temporary=0;last=None;best=pos=0;mandatory=[]
    for i,b in enumerate(budgets):
        current+=len(plan.perfect_groups.get(i,()))
        count=len(plan.suffix_dates.get((i,),()))
        extra=count-b
        permanent=max(permanent,current+min(extra,0))
        if current+extra+pos>best:best=current+extra+pos;last=i
        if extra>0:
            mandatory.append((i,extra));temporary+=extra;pos+=extra
    saved=set();remaining=permanent
    for first,ids in sorted(plan.perfect_groups.items()):
        take=min(remaining,len(ids));saved.update(ids[:take]);remaining-=take
        if not remaining:break
    for i,needed in mandatory:saved.update(plan.suffix_dates[i,][-needed:])
    require(not remaining and len(saved)==permanent+temporary==best,"wrong arithmetic native frontier")
    certificate=() if last is None else tuple([i for i,needed in mandatory if i<last]+[last])
    missing=[];active=0
    for t,b in enumerate(budgets):
        active+=len(plan.perfect_groups.get(t,()))
        missing.append(max(0,active-permanent)+min(b,len(plan.suffix_dates.get((t,),()))))
    require(all(a<=b for a,b in zip(missing,budgets,strict=True)),"infeasible closed-form cache")
    return Solution(frozenset(saved),certificate,tuple(missing),len(plan.perfect_groups)+len(plan.suffix_dates),0)
