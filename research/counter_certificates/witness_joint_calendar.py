"""Choose the cumulative reference heads and their subordinate cosignatures under absolute per-release deadlines."""

from dataclasses import dataclass
from math import gcd

from packed_digit_runs import require
from vindex_history import uint
from witness_subtree_deadlines import eligible_start,plan


class Minima:
    def __init__(self,values):
        self.levels=[tuple(values)]
        step=1
        while 2*step<=len(values):
            prev=self.levels[-1]
            self.levels.append(tuple(min(v,w) for v,w in zip(prev,prev[step:])))
            step*=2

    def at(self,lo,hi):
        power=(hi-lo).bit_length()-1
        row=self.levels[power]
        return min(row[lo],row[hi-(1<<power)])


@dataclass(frozen=True,slots=True)
class Result:
    cost:int
    references:tuple
    extras:int
    max_labels:int
    transitions:int


def _carry(begin,last,first_free,height,minima,due,at):
    width=1<<height
    prior_page=begin//width*width;open_page=last//width*width
    expired=due is not None and due<at
    if expired:due=None
    stop=min(first_free,open_page)
    # All newly observed nonfree positions before the new partial tile fit in these completed tiles.
    finished=(stop-1)//width-begin//width+1 if begin<stop else 0
    if prior_page<open_page and due is not None:
        if not finished:finished=1
        due=None
    start=max(begin,open_page)
    if start<first_free:
        fresh=minima.at(start,first_free)
        due=fresh if due is None else min(due,fresh)
    return int(expired)+finished,due


def optimal(heads,deadlines,height,*,head_cost=1,subtree_cost=1,mandatory=(),eager=False):
    """Find the exact least integral cost. A selected head is available at its original certified time."""
    require(heads and type(height) is int and 0<=height<=64 and type(subtree_cost) is int and subtree_cost>0
            and all(uint(t) and uint(n) and n>0 for t,n in heads)
            and all(t<u and n<m for (t,n),(u,m) in zip(heads,heads[1:])),'invalid candidate source heads or cost')
    times=(0,*[t for t,_ in heads]);sizes=(0,*[n for _,n in heads]);n=sizes[-1]
    require(len(deadlines)==n and all(uint(d) for d in deadlines),'an absolute deadline is required for every source issuance')
    prices=[0]+([head_cost]*len(heads) if type(head_cost) is int else [head_cost[v] for v in sizes[1:]])
    require(all(type(c) is int and c>0 for c in prices[1:]),'invalid reference price')
    mandatory=set(mandatory);require(mandatory<=set(sizes[1:]),'unavailable required reference')
    infinity=max(deadlines)+1
    def urgency(d):return infinity if d is None else d
    table=[{None:(0,None,None)}];rmq=Minima(deadlines)
    divisor=gcd(subtree_cost,*prices[1:]);max_labels=1;transitions=0;floor=0
    for j in range(1,len(sizes)):
        b=sizes[j];at=times[j];first_free=eligible_start(b,height);found={}
        for i in range(j-1,floor-1,-1):
            a=sizes[i]
            if rmq.at(a,b)<at:break
            for pending,(before,_,_) in table[i].items():
                local,remaining=_carry(a,b,first_free,height,rmq,pending,at)
                if eager and remaining is not None:
                    local+=1;remaining=None
                cost=before+prices[j]+subtree_cost*local;transitions+=1
                if remaining not in found or cost<found[remaining][0]:found[remaining]=(cost,i,pending)
        if found:
            cheapest=min(v[0] for v in found.values())
            # Any prior state can clear its single pending tile here for one subtree fee.
            best_by_cost={}
            for d,path in found.items():
                c=path[0]
                if c<cheapest+subtree_cost and (c not in best_by_cost or urgency(d)>urgency(best_by_cost[c])):
                    best_by_cost[c]=d
            found={d:found[d] for c,d in best_by_cost.items()}
            max_labels=max(max_labels,len(found))
            require(len(found)<=min((1<<height)+1,subtree_cost//divisor),'incorrect active-state bound')
        table.append(found)
        if b in mandatory:floor=j
    require(table[-1],'no choice of genuine reference can meet all deadlines')
    j=len(heads);pending=min(table[j],key=lambda d:table[j][d][0]+int(d is not None)*subtree_cost)
    cost=table[j][pending][0]+int(pending is not None)*subtree_cost
    chosen=[]
    while j:
        chosen.append(j);_,j,pending=table[j][pending]
    chosen.reverse();selected=tuple(heads[j-1] for j in chosen)
    observed=dict(enumerate(deadlines))
    if eager:
        a=0
        for t,b in selected:
            for i in range(a,b):observed[i]=t
            a=b
    basis=plan(selected,observed,height)
    require(cost==sum(prices[j] for j in chosen)+subtree_cost*len(basis.seals),'inconsistent recovered witnessing calendar')
    return Result(cost,tuple(sizes[j] for j in chosen),len(basis.seals),max_labels,transitions)
