"""Exact joint checkpoint scheduling with dynamically maintained cost/deadline range queries."""

from bisect import bisect_left
from heapq import heappop,heappush
from math import gcd,inf

from packed_digit_runs import require
from vindex_history import uint
from witness_joint_calendar import Result,_carry
from witness_subtree_deadlines import eligible_start


class Deadlines:
    def __init__(self,values):
        self.width=1<<(len(values)-1).bit_length();self.tree=[inf]*(2*self.width)
        self.tree[self.width:self.width+len(values)]=values
        for i in range(self.width-1,0,-1):self.tree[i]=min(self.tree[2*i],self.tree[2*i+1])

    def at(self,a,b):
        a+=self.width;b+=self.width;v=inf
        while a<b:
            if a&1:v=min(v,self.tree[a]);a+=1
            if b&1:b-=1;v=min(v,self.tree[b])
            a//=2;b//=2
        return v

    def last_below(self,stop,threshold):
        def visit(i,a,b):
            if a>=stop or self.tree[i]>=threshold:return -1
            if b==a+1:return a
            m=(a+b)//2
            right=visit(2*i+1,m,b) if m<stop else -1
            return right if right>=0 else visit(2*i,a,m)
        return visit(1,0,self.width)


class RankedMinima:
    """Keep the lowest K distinct costs and the latest effective deadline attaining each one."""
    def __init__(self,n,k):
        self.w=1<<(n-1).bit_length();self.k=k;self.tree=[()]*(2*self.w)

    def merge(self,x,y):
        if not x:return y
        if not y:return x
        if self.k==1:return (min(x[0],y[0]),)
        a=b=0;out=[]
        while len(out)<self.k and (a<len(x) or b<len(y)):
            if a==len(x) or b<len(y) and y[b][0]<x[a][0]:out.append(y[b]);b+=1
            elif b==len(y) or x[a][0]<y[b][0]:out.append(x[a]);a+=1
            else:out.append(min(x[a],y[b]));a+=1;b+=1
        return tuple(out)

    def set(self,i,rows):
        # A leaf can have multiple nondominated partial-tile deadlines at integral witness prices.
        best={}
        for v in rows:
            if v[0] not in best or v<best[v[0]]:best[v[0]]=v
        i+=self.w;self.tree[i]=tuple(sorted(best.values())[:self.k])
        while i>1:
            i//=2;self.tree[i]=self.merge(self.tree[2*i],self.tree[2*i+1])

    def at(self,a,b):
        x=();a+=self.w;b+=self.w
        while a<b:
            if a&1:x=self.merge(x,self.tree[a]);a+=1
            if b&1:b-=1;x=self.merge(x,self.tree[b])
            a//=2;b//=2
        return x


def _entry(records,price):
    return next((v for v in records if v[0]==price),None)


def _extra_count(selected,deadlines,height):
    """Check recovered cost in a dense chronological scan, without sorting or materializing optional signatures."""
    width=1<<height;page=-1;due=None;start=0;total=0
    for time,stop in selected:
        for i in range(start,eligible_start(stop,height)):
            tile=i//width
            if tile!=page or time>due:
                total+=1;page=tile;due=deadlines[i]
            else:due=min(due,deadlines[i])
        start=stop
    return total


def optimal_fast(heads,deadlines,height,*,head_cost=1,subtree_cost=1,mandatory=()):
    require(heads and type(height) is int and 0<=height<=64 and type(subtree_cost) is int and subtree_cost>0
            and all(uint(t) and uint(n) and n>0 for t,n in heads)
            and all(t<u and n<m for (t,n),(u,m) in zip(heads,heads[1:])),'invalid possible authenticated checkpoints')
    sizes=(0,*[n for _,n in heads]);N=sizes[-1];R=len(heads);B=1<<height;beta=subtree_cost
    require(len(deadlines)==N and all(uint(x) for x in deadlines),'invalid absolute source deadlines')
    prices=[0]+([head_cost]*R if type(head_cost) is int else [head_cost[x] for x in sizes[1:]])
    require(all(type(c) is int and c>0 for c in prices[1:]),'invalid full-reference fee')
    required=set(mandatory);require(required<=set(sizes[1:]),'unavailable requested source checkpoint')
    K=beta//gcd(beta,*prices[1:])
    absent=max(deadlines)+1;bounds=Deadlines(deadlines)
    same=RankedMinima(R+1,K);cross=RankedMinima(R+1,K);closed=RankedMinima(R+1,K)
    table=[{-1:(0,None,None)}];expirations=[];floor=0;transitions=0;max_labels=1

    def insert(j,at):
        plain=[];offset=[];settled=[]
        for pending,(cost,_,_) in table[j].items():
            expired=0<=pending<at
            surface=cost+beta*expired
            effective=absent if pending<0 or expired else pending
            plain.append((surface,-effective,j,pending))
            offset.append((surface-beta*(sizes[j]//B),0,j,pending))
            settled.append((cost+beta*(pending>=0),0,j,pending))
        same.set(j,plain);cross.set(j,offset);closed.set(j,settled)

    insert(0,0)
    for j,(at,b) in enumerate(heads,1):
        changed=set()
        while expirations and expirations[0][0]<at:changed.add(heappop(expirations)[1])
        for earlier in changed:insert(earlier,at)
        lower=max(floor,bisect_left(sizes,bounds.last_below(b,at)+1,0,j))
        free=eligible_start(b,height);page=b//B*B
        cut=bisect_left(sizes,min(free,page),lower,j)
        page_idx=bisect_left(sizes,page,lower,j);free_idx=bisect_left(sizes,free,lower,j)
        candidates=set()
        def add(values):
            for _,_,i,prior in values:candidates.add((i,prior))
        # These three bands have an identical successor deadline or only the old effective deadline.
        add(cross.at(lower,cut));add(closed.at(cut,page_idx));add(same.at(max(page_idx,free_idx),j))
        if page_idx<free_idx:
            # For a fixed cost C, F(i)=min deadline[sizes[i]:free] is nondecreasing.
            # G(i)=maximum effective deadline among C-cost suffix candidates is nonincreasing.
            # At the crossing of F and G one of the two adjacent suffix witnesses is optimal.
            for price,*_ in same.at(page_idx,free_idx):
                left,right=page_idx,free_idx
                while left<right:
                    mid=(left+right)//2
                    option=_entry(same.at(mid,free_idx),price)
                    if option is None or bounds.at(sizes[mid],free)>=-option[1]:right=mid
                    else:left=mid+1
                for p in (left-1,left):
                    if page_idx<=p<free_idx:
                        option=_entry(same.at(p,free_idx),price)
                        if option is not None:add((option,))
        found={}
        for i,prior in candidates:
            spent,until=_carry(sizes[i],b,free,height,bounds,None if prior<0 else prior,at)
            pending=-1 if until is None else until
            value=table[i][prior][0]+prices[j]+beta*spent;transitions+=1
            if pending not in found or value<found[pending][0]:found[pending]=(value,i,prior)
        if found:
            best={};minimum=min(v[0] for v in found.values())
            for pending,record in found.items():
                cost=record[0];score=absent if pending<0 else pending
                if cost<minimum+beta and (cost not in best or score>best[cost][0]):best[cost]=(score,pending)
            found={p:found[p] for _,p in best.values()}
            max_labels=max(max_labels,len(found))
        table.append(found);insert(j,at)
        for pending in found:
            if pending>=0:heappush(expirations,(pending,j))
        if b in required:floor=j
    require(table[-1],'no candidate schedule meets every publication deadline')
    j=R;pending=min(table[j],key=lambda d:table[j][d][0]+beta*(d>=0))
    value=table[j][pending][0]+beta*(pending>=0);selected=[]
    while j:
        selected.append(j);_,j,pending=table[j][pending]
    selected.reverse();references=tuple(heads[i-1] for i in selected)
    extras=_extra_count(references,deadlines,height)
    require(sum(prices[i] for i in selected)+beta*extras==value,'wrong native signature count for accelerated calendar')
    return Result(value,tuple(sizes[i] for i in selected),extras,max_labels,transitions)


def eager_fast(heads,deadlines,height,*,head_cost=1,subtree_cost=1):
    """Exact strong baseline requiring every newly covered row to be serviceable at its first chosen reference."""
    require(heads and type(height) is int and 0<=height<=64 and type(subtree_cost) is int and subtree_cost>0
            and all(uint(t) and uint(n) and n>0 for t,n in heads) and all(t<u and n<m for (t,n),(u,m) in zip(heads,heads[1:])),
            'invalid candidate reference schedule')
    sizes=(0,*[n for _,n in heads]);n=sizes[-1];width=1<<height;beta=subtree_cost
    require(len(deadlines)==n and all(uint(d) for d in deadlines),'incorrect absolute deadlines')
    fees=[0]+([head_cost]*len(heads) if type(head_cost) is int else [head_cost[s] for s in sizes[1:]])
    require(all(type(c) is int and c>0 for c in fees[1:]),'wrong full-reference fee')
    keep=RankedMinima(len(sizes),1);offset=RankedMinima(len(sizes),1);bounds=Deadlines(deadlines)
    parent=[-1];cost=[0];keep.set(0,[(0,0)]);offset.set(0,[(0,0)]);tested=0
    for j,(time,b) in enumerate(heads,1):
        begin=bisect_left(sizes,bounds.last_below(b,time)+1,0,j)
        free=eligible_start(b,height);mid=bisect_left(sizes,free,begin,j)
        options=list(keep.at(mid,j))
        paid=offset.at(begin,mid)
        if paid:
            v,i=paid[0];options.append((v+beta*((free+width-1)//width),i))
        tested+=len(options)
        if not options:cost.append(None);parent.append(None);continue
        v,i=min(options);v+=fees[j];parent.append(i);cost.append(v)
        keep.set(j,[(v,j)]);offset.set(j,[(v-beta*(b//width),j)])
    require(cost[-1] is not None,'unattainable eager schedule')
    selected=[];j=len(heads)
    while j:selected.append(j);j=parent[j]
    selected.reverse();ds=[0]*n;first=0
    for j in selected:
        t,b=heads[j-1];ds[first:b]=[t]*(b-first);first=b
    extra=_extra_count(tuple(heads[j-1] for j in selected),ds,height)
    require(cost[-1]==sum(fees[j] for j in selected)+beta*extra,'incorrect eager reconstruction')
    return Result(cost[-1],tuple(sizes[j] for j in selected),extra,1,tested)
