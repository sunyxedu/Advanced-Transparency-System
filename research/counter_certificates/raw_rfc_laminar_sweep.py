"""Exact original RFC storage and an original-date dual with one scalar sweep and a monotone tree DP."""

from packed_digit_runs import require
from raw_rfc_laminar_flow import Solution


def _clamp(value,size):
    return max(0,min(value,size))


def solve(plan,budgets):
    E=len(plan.dates)
    require(len(budgets)==E and all(type(x)is int and x>=0 for x in budgets),"invalid raw restore budgets")
    permanent=[];total=0
    for i in range(E):
        total+=len(plan.perfect_groups.get(i,()));permanent.append(total)
    actual=plan.active_counts()
    suffix=[a-p for a,p in zip(actual,permanent,strict=True)]
    low=max([0,*[p-b for p,b in zip(permanent,budgets,strict=True)]])
    parent=[-1];children=[[]];mass=[0];anc=[0];ids=[()]
    deepest=[0]*E;events={low:0,total:0};constants=[]
    for dates,group in sorted(plan.suffix_dates.items(),key=lambda z:(-len(z[0]),z[0][0])):
        previous=deepest[dates[0]];v=len(parent)
        for i in dates:
            require(deepest[i]==previous,"not the genuine laminar raw sequence")
            deepest[i]=v
        parent.append(previous);children[previous].append(v);children.append([])
        m=len(group);mass.append(m);ids.append(group)
        h=anc[previous]+mass[previous];anc.append(h)
        baseline=_clamp(max(suffix[i]-budgets[i] for i in dates)-h,m)
        tail=max(actual[i]-budgets[i] for i in dates)-h-baseline
        span=m-baseline
        constants.append((baseline,tail,span))
        start,stop=max(low,tail-span),min(total,tail)
        if start<stop:
            events[start]=events.get(start,0)-1;events[stop]=events.get(stop,0)+1
    def amount(k,row):
        base,tail,span=row
        return base+_clamp(tail-k,span)
    value=low+sum(amount(low,c) for c in constants)
    best=low;best_value=value;slope=1;before=low
    for k in sorted(events):
        value+=(k-before)*slope
        if value<=best_value:best,best_value=k,value
        slope+=events[k];before=k
    keep=set();want=best
    for t in range(E):
        group=plan.perfect_groups.get(t,())
        count=min(want,len(group));keep.update(group[:count]);want-=count
    for group,c in zip(ids[1:],constants,strict=True):
        count=amount(best,c)
        if count:keep.update(group[-count:])
    require(len(keep)==best_value,"invalid integer raw sweep")

    # Independent original-date certificate. In the laminar tree, activating any
    # eligible date earns each ancestor's multiplicity exactly once.
    first_date=len(parent)
    for t,p in enumerate(deepest):
        v=len(parent);parent.append(p);children[p].append(v);children.append([]);mass.append(0)
    values=[None]*len(parent);positive=[0]*len(parent);maximum=[None]*len(parent)
    dual=0;ending=None
    for t,b in enumerate(budgets):
        child=t+first_date
        old=None;new=forced=-b;values[child]=new
        while child:
            v=parent[child]
            nonnegative=max(0,old or 0)
            forced=mass[v]+forced+positive[v]-nonnegative
            positive[v]+=max(0,new)-nonnegative
            maximum[v]=new if maximum[v] is None else max(maximum[v],new)
            old,new=values[v],mass[v]+(positive[v] if positive[v] else maximum[v])
            values[v]=new;child=v
        bound=permanent[t]+forced
        if bound>dual:dual,ending=bound,t
    prices=[]
    if ending is not None:
        # Recover the optimizing date set without retaining every intermediate DP version.
        static=[None]*len(parent)
        winner_leaf=first_date+ending;forced=set();v=winner_leaf
        while v>=0:forced.add(v);v=parent[v]
        for t in range(ending+1):static[first_date+t]=-budgets[t]
        for v in reversed(range(first_date)):
            available=[static[x] for x in children[v] if static[x] is not None]
            if available:static[v]=mass[v]+(sum(x for x in available if x>0) if max(available)>0 else max(available))
        waiting=[0]
        while waiting:
            v=waiting.pop()
            if v>=first_date:prices.append(v-first_date);continue
            allowed=[x for x in children[v] if static[x] is not None]
            active=[x for x in allowed if x in forced or static[x]>0]
            if not active:active=[max(allowed,key=lambda x:static[x])]
            waiting.extend(active)
        prices.sort()
    require(best_value==dual,"raw primal and independently priced dates differ")
    witnesses=set(prices)
    union=permanent[prices[-1]] if prices else 0
    union+=sum(len(g) for dates,g in plan.suffix_dates.items() if any(i in witnesses for i in dates))
    missing=[a-min(best,p) for a,p in zip(actual,permanent,strict=True)]
    for (dates,group),c in zip(sorted(plan.suffix_dates.items(),key=lambda row:(-len(row[0]),row[0][0])),constants,strict=True):
        quantity=amount(best,c)
        if quantity:
            for t in dates:missing[t]-=quantity
    require(union-sum(budgets[i] for i in prices)==best_value and
            all(a<=b for a,b in zip(missing,budgets,strict=True)),"invalid original word/cut certificate")
    return Solution(frozenset(keep),tuple(prices),tuple(missing),len(ids)-1+len(plan.perfect_groups),0)
