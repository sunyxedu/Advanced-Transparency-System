"""Use the nearest surviving atom to shrink native interval-transfer tables and price absolute switch ranks."""

from bisect import bisect_left,bisect_right

from dynamic_interval_assignment import _spec,_side_step


class _Domain:
    def __init__(self,starts,last):
        if last is None:
            self.states=[(None,0,0)]
            self.nleft=0
            return
        a,b=starts
        recent_a,recent_b=bisect_right(a,last),bisect_right(b,last)
        # Exactly one most recent color occupies last; the other color precedes it.
        self.nleft=1+bisect_left(b,last)
        self.states=[(0,recent_a,r) for r in range(self.nleft)]
        self.states.extend((1,l,recent_b) for l in range(1+bisect_left(a,last)))

    def index(self,state):
        c,l,r=state
        if c is None:
            j=0
        elif c==0:
            j=r
        else:
            j=self.nleft+l
        if self.states[j]!=state:
            raise AssertionError('unreachable predecessor rank after transfer')
        return j


class _Node:
    def __init__(self,a,b,parent):
        self.a=a
        self.b=b
        self.parent=parent
        self.left=self.right=None
        self.rows=None
        self.count=0
        self.last=None

    def totals(self):
        self.count=self.left.count+self.right.count
        self.last=self.right.last if self.right.count else self.left.last

    def empty_effect(self,state):
        c,l,r=state
        out_l,pay_l=self.passive[0][l]
        out_r,pay_r=self.passive[1][r]
        return (c,out_l,out_r),pay_l+pay_r


def _empty_join(left,right):
    transfers=[]
    for c in (0,1):
        row=[]
        for mid,cost in left.passive[c]:
            end,additional=right.passive[c][mid]
            row.append((end,cost+additional))
        transfers.append(row)
    return transfers


def _mark_path(nodes,node):
    while node is not None and node not in nodes:
        nodes.add(node)
        node=node.parent


class CompactIntervalAssignment:
    """Switch tiers give (first surviving zero-based rank, fee) for either change of color."""
    def __init__(self,m,left,right,*,fees=None,licence=(0,0,0,0),switch_tiers=None):
        self.licence,self.fees,ends,self.cuts,track=_spec(m,left,right,fees,licence)
        tiers=tuple(switch_tiers) if switch_tiers is not None else ((0,0),)
        if not tiers or any(not isinstance(entry,(tuple,list)) or len(entry)!=2 for entry in tiers):
            raise ValueError('expected rank and switch fee pairs')
        if tiers[0][0]!=0 or any(type(t) is not int or t<=p or type(v) is not int or v<0
                for (t,v),p in zip(tiers,[-1,*[x[0] for x in tiers[:-1]]],strict=True)):
            raise ValueError('invalid step tariff for absolute switch ordinals')
        self.ranks=tuple(t for t,_ in tiers)
        self.prices=tuple(v for _,v in tiers)
        self.m=m
        self.active=[True]*m
        self.leaves=[]
        self.nodes=[]
        self.updates=0
        self.relaxations=0
        self.max_crossing=tuple(max(len(s[c])-int(track[c]) for s in self.cuts) for c in (0,1))
        self.max_states=max(2+len(s[0])+len(s[1]) for s in self.cuts)
        def build(a,b,parent):
            node=_Node(a,b,parent)
            self.nodes.append(node)
            if b-a==1:
                steps=[_side_step(self.cuts[a][c],self.cuts[b][c],ends[a][c]) for c in (0,1)]
                node.passive=[v[0] for v in steps]
                node.hit=[v[1] for v in steps]
                self.leaves.append(node)
            else:
                mid=(a+b)//2
                node.left=build(a,mid,node)
                node.right=build(mid,b,node)
                node.passive=_empty_join(node.left,node.right)
            return node
        self.root=build(0,m,None) if m else None
        if m:
            self.reset(self.active)

    def _render(self,node,previous,rank):
        if not node.count:
            node.rows=None
            node.before=node.after=None
            return
        node.before=_Domain(self.cuts[node.a],previous)
        node.after=_Domain(self.cuts[node.b],node.last)
        width=len(node.after.states)
        rows=[]
        if node.b-node.a==1:
            fee=self.fees[node.a]
            switch=self.prices[bisect_right(self.ranks,rank)-1]
            for state in node.before.states:
                c,l,r=state
                row=[]
                for side in (0,1):
                    if fee[side] is None:
                        continue
                    out_l,price_l=node.hit[0] if side==0 else node.passive[0][l]
                    out_r,price_r=node.hit[1] if side==1 else node.passive[1][r]
                    cost=fee[side]+price_l+price_r+(switch if c is not None and c!=side else 0)
                    row.append((node.after.index((side,out_l,out_r)),cost,side))
                rows.append(tuple(row))
        elif not node.left.count:
            for state in node.before.states:
                new,add=node.left.empty_effect(state)
                mid=node.right.before.index(new)
                row=[(end,value+add,mid) for end,value,_ in node.right.rows[mid]]
                self.relaxations+=len(row)
                rows.append(tuple(row))
        else:
            # An empty right child acts independently on the two input ranks.
            after=None
            if not node.right.count:
                after=[]
                for state in node.left.after.states:
                    new,add=node.right.empty_effect(state)
                    after.append(((node.after.index(new),add,None),))
            following=after if after is not None else node.right.rows
            for first in node.left.rows:
                prices=[None]*width
                for mid,start_cost,_ in first:
                    alts=following[mid]
                    self.relaxations+=len(alts)
                    for end,cost,_ in alts:
                        value=start_cost+cost
                        if prices[end] is None or prices[end][0]>value:
                            prices[end]=(value,mid)
                rows.append(tuple((j,v[0],v[1]) for j,v in enumerate(prices) if v is not None))
        node.rows=rows
        self.updates+=1

    def reset(self,active):
        if len(active)!=self.m or any(type(x) is not bool for x in active):
            raise ValueError('invalid active atom mask')
        self.active=list(active)
        self.previous=[-1]*self.m
        self.next=[self.m]*self.m
        last=-1
        for i,enabled in enumerate(active):
            if enabled:
                self.previous[i]=last
                if last>=0:
                    self.next[last]=i
                last=i
        def visit(node,previous,rank):
            if node.b-node.a==1:
                node.count=int(active[node.a])
                node.last=node.a if node.count else None
            else:
                visit(node.left,previous,rank)
                before=node.left.last if node.left.count else previous
                visit(node.right,before,rank+node.left.count)
                node.totals()
            self._render(node,previous,rank)
        if self.root:
            visit(self.root,None,0)

    def _rank(self,node):
        rank=0
        while node.parent:
            if node.parent.right is node:
                rank+=node.parent.left.count
            node=node.parent
        return rank

    def _select(self,rank):
        node=self.root
        while node.b-node.a>1:
            if rank<node.left.count:
                node=node.left
            else:
                rank-=node.left.count
                node=node.right
        return node

    def _refresh(self,dirty):
        def visit(node,previous,offset):
            if node not in dirty:
                return
            if node.left is not None:
                visit(node.left,previous,offset)
                before=node.left.last if node.left.count else previous
                visit(node.right,before,offset+node.left.count)
            self._render(node,previous,offset)
        visit(self.root,None,0)

    def remove_many(self,indices):
        indices=tuple(indices)
        if any(type(i) is not int or not 0<=i<self.m for i in indices):
            raise ValueError('invalid removed atom')
        gone=[]
        old_count=self.root.count if self.root else 0
        for i in indices:
            if self.active[i]:
                gone.append(i)
                self.active[i]=False
        if not gone:
            return
        old_thresholds=[]
        for j in range(1,bisect_left(self.ranks,old_count)):
            t=self.ranks[j]
            old_thresholds.append((t,self._select(t)))
        successors={self.next[i] for i in gone if self.next[i]<self.m and self.active[self.next[i]]}
        dirty=set()
        for i in gone:
            p,q=self.previous[i],self.next[i]
            if p>=0:
                self.next[p]=q
            if q<self.m:
                self.previous[q]=p
            leaf=self.leaves[i]
            leaf.count,leaf.last=0,None
            _mark_path(dirty,leaf)
        def counts(node):
            if node not in dirty or node.left is None:
                return
            counts(node.left)
            counts(node.right)
            node.totals()
        counts(self.root)
        for i in successors:
            _mark_path(dirty,self.leaves[i])
        # Only survivors between the old and new absolute rank boundary change tiers.
        for t,old_high in old_thresholds:
            start=self._rank(old_high)
            stop=min(t,self.root.count)
            if start<stop:
                i=self._select(start).a
                for _ in range(start,stop):
                    _mark_path(dirty,self.leaves[i])
                    i=self.next[i]
        self._refresh(dirty)

    def set_active(self,i,active):
        if type(i) is not int or not 0<=i<self.m or type(active) is not bool:
            raise ValueError('invalid changed atom')
        if self.active[i]==active:
            return
        if not active:
            self.remove_many((i,))
            return
        leaf=self.leaves[i]
        rank,count=self._rank(leaf),self.root.count
        dirty=set()
        _mark_path(dirty,leaf)
        nxt=self._select(rank) if rank<count else None
        if nxt:
            _mark_path(dirty,nxt)
        for j in range(bisect_right(self.ranks,rank),len(self.ranks)):
            old=self.ranks[j]-1
            if old>=count:
                break
            _mark_path(dirty,self._select(old))
        p=self._select(rank-1).a if rank else -1
        q=nxt.a if nxt else self.m
        self.previous[i],self.next[i]=p,q
        if p>=0:
            self.next[p]=i
        if q<self.m:
            self.previous[q]=i
        self.active[i]=True
        leaf.count,leaf.last=1,i
        node=leaf.parent
        while node:
            node.totals()
            node=node.parent
        self._refresh(dirty)

    def _best(self):
        if self.root is None or not self.root.count:
            return (self.licence[0],0) if self.licence[0] is not None else None
        best=None
        for j,cost,_ in self.root.rows[0]:
            _,l,r=self.root.after.states[j]
            fee=self.licence[int(l>0)+2*int(r>0)]
            if fee is not None:
                candidate=cost+fee,j
                if best is None or candidate<best:
                    best=candidate
        return best

    def cost(self):
        best=self._best()
        return best[0] if best is not None else None

    def plan(self):
        best=self._best()
        if best is None:
            return None
        choices=[None]*self.m
        if self.root is None or not self.root.count:
            return tuple(choices)
        stack=[(self.root,0,best[1])]
        while stack:
            node,start,end=stack.pop()
            mid=next(step for j,_,step in node.rows[start] if j==end)
            if node.b-node.a==1:
                choices[node.a]=mid
            else:
                if node.right.count:
                    stack.append((node.right,mid,end))
                if node.left.count:
                    stack.append((node.left,start,mid))
        return tuple(choices)

    def entries(self):
        return sum(len(row) for node in self.nodes if node.rows is not None for row in node.rows)
