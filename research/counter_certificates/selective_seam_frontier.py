"""Price one-shot selective replay of a deterministic stateful trace with independently certified forward intervals."""

from dataclasses import dataclass
from bisect import bisect_right
from packed_digit_runs import require
from rank_page_cover import split_size


@dataclass(slots=True)
class Choice:
    cost:int
    used_raw:bool
    actions:tuple=()
    children:tuple=()

    def witness(self):
        todo=[self]
        steps=[]
        while todo:
            v=todo.pop()
            steps.extend(v.actions)
            todo.extend(v.children)
        return sorted(steps,key=lambda x:(x[1],x[2],x[0]))


def _best(choices):
    # Preserve the cheaper option conditional on whether the original raw Merkle subtree is opened.
    out={}
    for c in choices:
        if c.used_raw not in out or c.cost<out[c.used_raw].cost:
            out[c.used_raw]=c
    return tuple(out.values())


def _combined(a,b):
    return Choice(a.cost+b.cost,a.used_raw or b.used_raw,children=(a,b))


class Laminar:
    """Arbitrary prices on one native binary hierarchy. Entering digest, concrete state and output are distinct."""
    def __init__(self,raw,state_bytes,seams=(),summaries=(),*,raw_marginal=()):
        self.raw=tuple(raw)
        self.state=tuple(state_bytes)
        self.seams=dict(seams)
        self.summaries=dict(summaries)
        self.marginal=dict(raw_marginal)
        self.n=len(self.raw)
        require(len(self.state)==self.n+1 and all(type(v) is int and v>=0 for group in
                (self.raw,self.state,self.seams.values(),self.summaries.values(),self.marginal.values()) for v in group),
                'invalid selective replay prices')
        nodes=set()
        def visit(a,b):
            nodes.add((a,b))
            if b>a+1:
                m=a+split_size(b-a)
                visit(a,m)
                visit(m,b)
        if self.n:
            visit(0,self.n)
        require(set(self.seams)<=nodes and set(self.summaries)<=nodes and set(self.marginal)<=nodes,
                'unavailable certificate or raw boundary in laminar scheme')

    def plan(self,selected,*,exit_state=0,initial_full=True):
        """exit_state is 0 for no exit, 1 for an authenticated digest, 2 for its concrete state body."""
        selected=set(selected)
        require(all(type(i) is int and 0<=i<self.n for i in selected) and exit_state in (0,1,2),
                'invalid selective request')
        if not self.n:
            if exit_state==2 and not initial_full:
                return Choice(self.state[0],False,(('body',0,0),))
            return Choice(0,False)
        def solve(a,b):
            v=a,b
            leaf=b==a+1
            if leaf:
                demand=a in selected
            else:
                m=a+split_size(b-a)
                left,ask_left=solve(a,m)
                right,ask_right=solve(m,b)
                demand=ask_left or ask_right
            dp={}
            for requested in (False,True):
                for materialized in (False,True):
                    for need in (0,1,2):
                        wants=requested and demand
                        choices=[]
                        if need==0 and not wants:
                            choices.append(Choice(0,False))
                        if leaf and (need or wants):
                            body=() if materialized else (('body',a,a),)
                            choices.append(Choice(self.raw[a]+(0 if materialized else self.state[a]),True,
                                                  body+(('raw',a,b),)))
                        if not leaf and (need or wants):
                            if need==0 and not (requested and ask_right):
                                choices.extend(left[requested,materialized,0])
                            else:
                                for full_mid in (False,True):
                                    for lhs in left[requested,materialized,2 if full_mid else 1]:
                                        for rhs in right[requested,full_mid,need]:
                                            choices.append(_combined(lhs,rhs))
                        # A skip can branch from the same authenticated start that services targets inside.
                        # If an interior proof already produced the end, the through-children alternative covers it.
                        if need and v in self.seams and (not leaf or not wants):
                            inside=dp[requested,materialized,0] if not leaf else (Choice(0,False),)
                            op=(('seam',a,b),)+((('body',b,b),) if need==2 else ())
                            for base in inside:
                                extra=self.seams[v]+(self.state[b] if need==2 else 0)
                                choices.append(Choice(base.cost+extra,base.used_raw,op,(base,)))
                        if v in self.summaries and (need or wants):
                            # The authorized local summary establishes all demanded local outputs and the digest.
                            op=(('summary',a,b),)
                            choices.append(Choice(self.summaries[v]+(self.state[b] if need==2 else 0),False,
                                                  op+((('body',b,b),) if need==2 else ())))
                            if need==2 and wants:
                                for base in dp[False,materialized,2]:
                                    if base.used_raw:
                                        choices.append(Choice(base.cost+self.summaries[v],True,op,(base,)))
                        dp[requested,materialized,need]=_best(choices)
            # Apply this shared native opening toll once, after this interval's own alternatives are settled.
            marginal=self.marginal.get(v,0)
            if marginal:
                dp={key:tuple(Choice(c.cost+(marginal if c.used_raw else 0),c.used_raw,c.actions,c.children)
                              for c in choices) for key,choices in dp.items()}
            return dp,demand
        dp,_=solve(0,self.n)
        return min(dp[True,initial_full,exit_state],key=lambda v:v.cost)

    def price(self,actions,selected,*,exit_state=0,initial_full=True):
        """Independent forward availability and payment check for a reconstructed certificate/replay witness."""
        known={0}
        full={0} if initial_full else set()
        indices=set()
        paid=0
        # At an endpoint, verify every incoming forward edge before using a checked state body or outgoing edge.
        ordered=sorted(actions,key=lambda x:(x[1],x[0]!='body',x[2]))
        served=set()
        for op,a,b in ordered:
            require(a in known,'unauthenticated entering state')
            if op=='body':
                require(a==b,'invalid concrete state opening')
                paid+=self.state[a]
                full.add(a)
            elif op=='raw':
                require(a in full and b==a+1,'unrestored raw execution')
                paid+=self.raw[a]
                indices.add(a)
                served.add(a)
                known.add(b)
                full.add(b)
            else:
                library=self.seams if op=='seam' else self.summaries if op=='summary' else {}
                require((a,b) in library,'unknown independent mapper certificate')
                paid+=library[a,b]
                known.add(b)
                if op=='summary':
                    served.update(i for i in selected if a<=i<b)
        require(set(selected)<=served and (not exit_state or self.n in known)
                and (exit_state!=2 or self.n in full),'unserved original transition or terminal state')
        for (a,b),cost in self.marginal.items():
            if any(a<=i<b for i in indices):
                paid+=cost
        return paid


def unit_plan(intervals):
    """Exactly optimal raw+dyadic reachability instructions for ordered disjoint mandatory raw runs."""
    raw=0
    jumps=[]
    previous=0
    for a,b in intervals:
        require(type(a) is int and type(b) is int and previous<=a<b,'invalid original run order')
        x=a
        while x>previous:
            parent=x-(x&-x)
            jumps.append((parent,x))
            x=parent
        raw+=b-a
        previous=b
    return raw,tuple(sorted(jumps))


def even_checkpoint_bound(n,stored,requests):
    """Exact worst raw work after granting any stored right endpoint as a free absolute starting state."""
    require(all(type(x) is int and x>=0 for x in (n,stored,requests)),'invalid free-checkpoint parameters')
    if not n or not requests:
        return 0
    gaps=min(n,stored+1)
    wanted=min(requests,gaps)
    quotient,remainder=divmod(n,gaps)
    return wanted*quotient+min(wanted,remainder)


class CoarseRadix:
    """An online-issuable interval dictionary for arbitrary cold requests on a declared finite capacity."""
    def __init__(self,n,receipts,runs,radix):
        require(type(n) is int and 1<=n and type(receipts) is int and receipts>=0 and type(runs) is int
                and 1<=runs<=n and type(radix) is int and radix>=2,'invalid selective archive parameters')
        self.n,self.runs,self.radix=n,runs,radix
        self.library=set()
        self.grid=[]
        self.blocks=[]
        count=min(receipts//2,n)
        if count<runs:
            return
        self.grid=[i*n//count for i in range(count+1)]
        self.blocks=[i*count//runs for i in range(runs+1)]
        for a,b in zip(self.blocks,self.blocks[1:]):
            self.library.add((self.grid[a],self.grid[b]))
            for t in range(1,b-a+1):
                self.library.add((self.grid[a+self.previous(t)],self.grid[a+t]))
        require(len(self.library)<=receipts,'coarse schedule exceeded retained-receipt count')

    def previous(self,t):
        unit=1
        while not (t//unit)%self.radix:
            unit*=self.radix
        return t-((t//unit)%self.radix)*unit

    def serve(self,requests):
        spans=tuple(requests)
        require(len(spans)<=self.runs and all(0<=a<b<=self.n for a,b in spans)
                and all(b<a for (_,b),(a,_) in zip(spans,spans[1:])),'invalid disjoint original run query')
        if not spans:
            return (),()
        if not self.grid:
            return ((0,spans[-1][1]),),()
        pieces=[]
        skips=set()
        deepest=0
        for a,b in spans:
            i=bisect_right(self.grid,a)-1
            macro=bisect_right(self.blocks,i)-1
            deepest=max(deepest,macro)
            start=self.blocks[macro]
            x=i-start
            while x:
                y=self.previous(x)
                skips.add((self.grid[start+y],self.grid[start+x]))
                x=y
            lo=self.grid[i]
            if pieces and lo<=pieces[-1][1]:
                pieces[-1]=(pieces[-1][0],b)
            else:
                pieces.append((lo,b))
        for i in range(deepest):
            skips.add((self.grid[self.blocks[i]],self.grid[self.blocks[i+1]]))
        require(skips<=self.library,'unpublished source interval used')
        return tuple(pieces),tuple(sorted(skips))
