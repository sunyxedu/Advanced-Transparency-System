"""Plan connected disk clusters and multiversion pages for unchanged historical Patricia proofs."""

from bisect import bisect_left
from collections import Counter,deque
from math import gcd

import numpy as np

from packed_digit_runs import require


def page_ranges(births,deaths,capacity,entry=8,*,greedy=False):
    """births[i] enters state i; deaths[i] disappears at the transition into i."""
    require(len(births)==len(deaths) and entry>=0 and capacity>=entry,'invalid page clock')
    if not births:
        return [],0
    n=len(births)
    prefix=[0]
    retired=[]
    gone=0
    for added,dead in zip(births,deaths,strict=True):
        require(added>=0 and 0<=dead<=prefix[-1]-gone,'impossible local row lifetime')
        gone+=dead
        retired.append(gone)
        prefix.append(prefix[-1]+added)
        require(entry+prefix[-1]-gone<=capacity,'one live snapshot exceeds the page budget')
    if greedy:
        groups=[]
        first=0
        for j in range(1,n):
            if entry+prefix[j+1]-retired[first]>capacity:
                groups.append((first,j))
                first=j
        groups.append((first,n))
        return groups,sum(entry+prefix[end]-retired[start] for start,end in groups)
    costs=[0]*(n+1)
    previous=[0]*(n+1)
    active=deque()
    for j in range(n):
        x=costs[j]-retired[j]
        while active and active[-1][1]>=x:
            active.pop()
        active.append((j,x))
        limit=entry+prefix[j+1]-capacity
        while active and retired[active[0][0]]<limit:
            active.popleft()
        left,price=active[0]
        costs[j+1]=entry+prefix[j+1]+price
        previous[j+1]=left
    groups=[]
    end=n
    while end:
        start=previous[end]
        groups.append((start,end))
        end=start
    return groups[::-1],costs[-1]


class NativeTopology:
    """Preorder-numbered final logical sites, with exclusive subtree end ranks."""

    def __init__(self,children):
        self.children=tuple(tuple(c) for c in children)
        n=len(children)
        require(n>0,'empty static topology')
        self.end=[0]*n
        self.parent=[-1]*n
        self.depth=[0]*n
        for i in reversed(range(n)):
            c=self.children[i]
            require(len(c) in (0,2),'original fork must be binary')
            if c:
                a,b=c
                require(a==i+1 and a<n and b==self.end[a] and b<n and self.end[b]>b,
                        'sites must be numbered in final preorder')
                self.parent[a]=self.parent[b]=i
            self.end[i]=self.end[c[-1]] if c else i+1
        require(self.end[0]==n,'disconnected logical sites')
        for i in range(1,n):
            self.depth[i]=1+self.depth[self.parent[i]]

    def spread(self,pairs):
        """Static-path control: charge every final edge an actual historical arc jumps over."""
        flow=[0]*len(self.children)
        for (a,b),w in pairs.items():
            require(a<b<self.end[a] and w>=0,'invalid old edge')
            flow[b]+=w
            flow[a]-=w
        result={}
        for i in reversed(range(1,len(flow))):
            p=self.parent[i]
            result[p,i]=flow[i]
            flow[p]+=flow[i]
        return result

    def partition(self,pairs,budget,*,row=50,digest=32,entry=8,site_weights=None):
        """Minimize compulsory row bytes plus a caller-priced sum of actual cross-cluster visits.

        pairs contains the complete cut penalty on each old edge, excluding the per-cluster header.
        budget limits the row bytes of the largest live snapshot in one cluster, excluding its header.
        """
        n=len(self.children)
        require(row>digest>=0 and entry>=0,'invalid native row tariff')
        if site_weights is None:
            unit=gcd(row+digest,row-digest)
            costs=[(row+digest if c else row-digest)//unit for c in self.children]
            cap=(budget-digest)//unit
        else:
            require(len(site_weights)==n and all(type(w) is int and w>0 for w in site_weights),'invalid native site weights')
            unit=int(np.gcd.reduce(site_weights))
            costs=[w//unit for w in site_weights]
            cap=budget//unit
        require(cap>=max(costs),'cluster cap too small for a single original site')
        rewards=Counter(pairs)
        for i in range(1,n):
            rewards[self.parent[i],i]+=entry
        incoming=[[] for _ in range(n)]
        for (a,b),w in rewards.items():
            require(0<=a<b<self.end[a] and type(w) is int and w>=0,'unpriced or nonancestral old edge')
            incoming[b].append((a,w))
        require(sum(rewards.values())<(1<<60),'reward too large for the fixed-word planner')
        starts=[]
        suffix=[]
        for arcs in incoming:
            arcs.sort()
            starts.append([a for a,_ in arcs])
            total=[0]*(len(arcs)+1)
            for i in reversed(range(len(arcs))):
                total[i]=total[i+1]+arcs[i][1]
            suffix.append(total)
        best=[0]*n
        child_best=[0]*n
        def solve(top,trace):
            # The initially excluded children contribute child_best[top]. Each selected
            # descendant replaces its independently partitioned subtree by its child subtrees.
            room=cap-costs[top]
            nodes=[]
            jumps=[]
            gain=[]
            todo=[(c,room,False) for c in reversed(self.children[top])]
            while todo:
                x,left,closing=todo.pop()
                if closing:
                    jumps[x]=len(nodes)
                elif costs[x]<=left:
                    pos=len(nodes)
                    nodes.append(x)
                    jumps.append(pos+1)
                    reward=suffix[x][bisect_left(starts[x],top)]
                    gain.append(reward+child_best[x]-best[x])
                    todo.append((pos,0,True))
                    todo.extend((c,left-costs[x],False) for c in reversed(self.children[x]))
            if not nodes:
                return [top] if trace else child_best[top]
            table=np.zeros((len(nodes)+1,room+1),dtype=np.int64)
            for i in reversed(range(len(nodes))):
                w=costs[nodes[i]]
                skip=table[jumps[i]]
                table[i,:w]=skip[:w]
                np.maximum(skip[w:],gain[i]+table[i+1,:room+1-w],out=table[i,w:])
            if not trace:
                return child_best[top]+int(table[0,room])
            chosen=[top]
            i=0
            while i<len(nodes):
                if table[i,room]==table[jumps[i],room]:
                    i=jumps[i]
                else:
                    x=nodes[i]
                    chosen.append(x)
                    room-=costs[x]
                    i+=1
            return chosen
        for i in reversed(range(n)):
            child_best[i]=sum(best[c] for c in self.children[i])
            best[i]=solve(i,False)
        owner=[-1]*n
        for i in range(n):
            if owner[i]<0:
                for x in solve(i,True):
                    owner[x]=i
        cut=sum(w for (a,b),w in rewards.items() if owner[a]!=owner[b])+entry
        require(cut==sum(rewards.values())-best[0]+entry,'incorrect reconstructed historical partition')
        return owner,cut
