"""Maintain exact two-source interval activation costs as genesis takes over individual ordered atoms."""

from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass

from term_interval_portfolio import Period


def _amount(x):
    return x is None or type(x) is int and x>=0


def _endings(m,left,right):
    ends=[[{},{}] for _ in range(m)]
    for side,items in enumerate((left,right)):
        for period in (items.values() if isinstance(items,Mapping) else items):
            if not isinstance(period,Period):
                period=Period(*period)
            a,b,w=period.first,period.last,period.weight
            if type(a) is not int or type(b) is not int or not 0<=a<=b<m or type(w) is not int or w<0:
                raise ValueError('invalid inclusive fixed-price interval')
            if w:
                ends[b][side][a]=ends[b][side].get(a,0)+w
    return ends


def _boundaries(m,ends,track):
    add=[[0,0] for _ in range(m)]
    for b,pair in enumerate(ends):
        for c,prices in enumerate(pair):
            for a in prices:
                if a!=b:
                    add[a][c]+=1
    outstanding=[{},{}]
    prior=[(-1,) if used else () for used in track]
    cuts=[]
    for i in range(m+1):
        # Starts are inserted in increasing order and removed after their last expiry.
        cuts.append(tuple(prior[c]+tuple(outstanding[c]) for c in (0,1)))
        if i<m:
            for c in (0,1):
                for a in ends[i][c]:
                    if a<i:
                        outstanding[c][a]-=1
                        if outstanding[c][a]==0:
                            del outstanding[c][a]
                if add[i][c]:
                    outstanding[c][i]=add[i][c]
    return cuts


def _side_step(before,after,closing):
    # A rank counts distinct crossing starts at or before the most recent occurrence of this color.
    skipped=[]
    price=0
    for bound in (-2,*before):
        price+=closing.get(bound,0)
        skipped.append((bisect_right(after,bound),price))
    return skipped,(len(after),sum(closing.values()))


def _spec(m,left,right,fees,licence):
    if type(m) is not int or m<0:
        raise ValueError('invalid atom count')
    p=tuple(licence)
    if len(p)!=4 or not all(map(_amount,p)):
        raise ValueError('invalid licence cost indexed by exact used-source mask')
    if fees is None:
        fees=[(0,0)]*m
    if len(fees)!=m or any(len(values)!=2 or not all(map(_amount,values)) for values in fees):
        raise ValueError('invalid per-atom fees')
    track=(p[0]!=p[1] or p[2]!=p[3],p[0]!=p[2] or p[1]!=p[3])
    ends=_endings(m,left,right)
    return p,fees,ends,_boundaries(m,ends,track),track


class _Leaf:
    def __init__(self,before,after,closing,fees):
        steps=[_side_step(before[c],after[c],closing[c]) for c in (0,1)]
        right_width=len(after[1])+1
        self.ncols=(len(after[0])+1)*right_width
        empty=[]
        active=[]
        for l,old_l in steps[0][0]:
            for r,old_r in steps[1][0]:
                empty.append(((l*right_width+r,old_l+old_r,None),))
                alternatives=[]
                if fees[0] is not None:
                    new_l,cost_l=steps[0][1]
                    alternatives.append((new_l*right_width+r,cost_l+old_r+fees[0],0))
                if fees[1] is not None:
                    new_r,cost_r=steps[1][1]
                    choice=(l*right_width+new_r,old_l+cost_r+fees[1],1)
                    if alternatives and alternatives[0][0]==choice[0]:
                        if choice[1]<alternatives[0][1]:
                            alternatives[0]=choice
                    else:
                        alternatives.append(choice)
                active.append(tuple(alternatives))
        self.tables=(empty,active)
        self.rows=active


class _Product:
    def __init__(self,left,right):
        self.left=left
        self.right=right
        self.ncols=right.ncols
        self.work=self.refresh()

    def refresh(self):
        rows=[]
        costs=[None]*self.ncols
        via=[0]*self.ncols
        work=0
        for candidates in self.left.rows:
            touched=[]
            for mid,first,_ in candidates:
                choices=self.right.rows[mid]
                work+=len(choices)
                for end,second,_ in choices:
                    value=first+second
                    if costs[end] is None:
                        touched.append(end)
                    elif value>=costs[end]:
                        continue
                    costs[end]=value
                    via[end]=mid
            rows.append(tuple((end,costs[end],via[end]) for end in touched))
            for end in touched:
                costs[end]=None
        self.rows=rows
        return work


class IntervalAssignment:
    """Per-side Periods are separately billed. None forbids a color or an exact used-source mask."""
    def __init__(self,m,left,right,*,fees=None,licence=(0,0,0,0)):
        self.licence,fees,ends,cuts,track=_spec(m,left,right,fees,licence)
        self.m=m
        self.active=[True]*m
        self.max_crossing=tuple(max(len(s[c])-int(track[c]) for s in cuts) for c in (0,1))
        self.max_states=max((1+len(s[0]))*(1+len(s[1])) for s in cuts)
        self.final_masks=[int(l>0)+2*int(r>0) for l in range(1+len(cuts[m][0])) for r in range(1+len(cuts[m][1]))]
        self.leaves=[]
        self.parents={}
        self.products=[]
        self.relaxations=0
        def build(a,b):
            if b-a==1:
                leaf=_Leaf(cuts[a],cuts[b],ends[a],fees[a])
                self.leaves.append(leaf)
                return leaf
            mid=(a+b)//2
            left=build(a,mid)
            right=build(mid,b)
            node=_Product(left,right)
            self.parents[left]=self.parents[right]=node
            self.products.append(node)
            self.relaxations+=node.work
            return node
        self.root=build(0,m) if m else None

    def set_active(self,i,active):
        if type(i) is not int or not 0<=i<self.m or type(active) is not bool:
            raise ValueError('invalid changed atom')
        if self.active[i]==active:
            return
        self.active[i]=active
        node=self.leaves[i]
        node.rows=node.tables[active]
        while node in self.parents:
            node=self.parents[node]
            self.relaxations+=node.refresh()

    def reset(self,active):
        if len(active)!=self.m or any(type(x) is not bool for x in active):
            raise ValueError('invalid active atom mask')
        self.active=list(active)
        for leaf,selected in zip(self.leaves,active,strict=True):
            leaf.rows=leaf.tables[selected]
        for node in self.products:
            self.relaxations+=node.refresh()

    def _best(self):
        if self.root is None:
            return (self.licence[0],0) if self.licence[0] is not None else None
        return min(((value+fee,end) for end,value,_ in self.root.rows[0]
                    if (fee:=self.licence[self.final_masks[end]]) is not None),default=None)

    def cost(self):
        result=self._best()
        return None if result is None else result[0]

    def plan(self):
        best=self._best()
        if best is None:
            return None
        if self.root is None:
            return ()
        out=[]
        stack=[(self.root,0,best[1])]
        while stack:
            node,initial,final=stack.pop()
            mid=next(via for end,_,via in node.rows[initial] if end==final)
            if isinstance(node,_Leaf):
                out.append(mid)
            else:
                stack.extend(((node.right,mid,final),(node.left,initial,mid)))
        return tuple(out)

    def entries(self):
        """Number of actually retained transition alternatives, excluding the public input."""
        return sum(len(row) for leaf in self.leaves for table in leaf.tables for row in table)+sum(
            len(row) for node in self.products for row in node.rows)


@dataclass(frozen=True,slots=True)
class Sweep:
    curve:tuple
    cost:int|None
    cutoff:int|None
    choices:tuple|None


def sweep(expires,left,right,points,*,fees=None,licence=(0,0,0,0),compact=True,switch_tiers=None):
    """An atom is active iff expiry > h. Points give each considered (h, genuine raw acquisition cost)."""
    expires=tuple(expires)
    if any(type(h) is not int or h<0 for h in expires):
        raise ValueError('invalid expiry')
    m=len(expires)
    if compact or switch_tiers is not None:
        from dynamic_predecessor_assignment import CompactIntervalAssignment
        machine=CompactIntervalAssignment(m,left,right,fees=fees,licence=licence,switch_tiers=switch_tiers)
    else:
        machine=IntervalAssignment(m,left,right,fees=fees,licence=licence)
    order=sorted(range(m),key=expires.__getitem__)
    at=0
    previous=-1
    result=[]
    optimum=None
    for h,raw in points:
        if type(h) is not int or not previous<h or not _amount(raw):
            raise ValueError('expected increasing nonnegative cutoffs and raw prices')
        old=at
        while at<m and expires[order[at]]<=h:
            at+=1
        if old<at:
            if compact or switch_tiers is not None:
                machine.remove_many(order[old:at])
            else:
                for j in range(old,at):
                    machine.set_active(order[j],False)
        native=machine.cost()
        total=None if raw is None or native is None else raw+native
        result.append((h,total))
        if total is not None and (optimum is None or total<optimum[0]):
            optimum=total,h,raw
        previous=h
    if optimum is None:
        return Sweep(tuple(result),None,None,None)
    cost,h,raw=optimum
    if h!=previous:
        machine.reset([e>h for e in expires])
    if machine.cost()!=cost-raw:
        raise AssertionError('optimal cutoff did not reproduce native charges')
    return Sweep(tuple(result),cost,h,machine.plan())
