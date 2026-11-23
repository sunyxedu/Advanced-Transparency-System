"""Causal flat or singled-out-slot publications over an absolute four-way Patricia hierarchy."""

from dataclasses import dataclass
from collections import defaultdict

from four_slot_layout import ordinary_or_slots
from four_slot_publisher import Canonical


@dataclass(frozen=True,slots=True)
class Event:
    version: int
    ids: tuple
    free: tuple
    prefix_free: tuple = ()


def sha_bundles(event):
    """The optional SHA blocks for a flat digit and each possible singled-out child."""
    a,b=event.ids[1][0],event.ids[0][0]
    flat=(('flat',a,b),)
    complements=tuple((('prefix',j,*children[:2]),('triple',j,*children))
                      for j,children in enumerate(event.ids))
    prepaid={term for j in event.free for term in complements[j]}
    prepaid.update(complements[j][0] for j in event.prefix_free)
    return (flat,*complements),prepaid


def sha_optimal_runs(events):
    """Exact shortest path after projecting retained computation onto surviving native terms."""
    costs={frozenset():0}
    trace=[]
    for t,event in enumerate(events):
        bundles,prepaid=sha_bundles(event)
        future=set()
        if t+1<len(events):
            next_bundles,next_prepaid=sha_bundles(events[t+1])
            future=set().union(*next_bundles)-next_prepaid
        next_costs={};parents={}
        for state,previous in costs.items():
            available=state|prepaid
            for action,requirements in enumerate(bundles):
                paid=available.union(requirements)
                outgoing=frozenset(paid & future)
                cost=previous+2+sum(term not in available for term in requirements)
                if outgoing not in next_costs or cost<next_costs[outgoing]:
                    next_costs[outgoing]=cost
                    parents[outgoing]=state,action-1
        trace.append(parents);costs=next_costs
    state=frozenset();schedule={};minimum=costs[state]
    for event,parents in zip(reversed(events),reversed(trace),strict=True):
        state,choice=parents[state];schedule[event.version]=choice
    return minimum,schedule


class InsuredPrefixes:
    """Use only released observations and reserve the cost of restoring the ordinary flat prefix."""
    def __init__(self,policy):
        self.policy=policy;self.credit=0;self.work=0;self.reference=0
        self.live={}

    def select(self,region,event,hit,run):
        bundles,prepaid=sha_bundles(event)
        old_flat,retained,old_debt=self.live.get(region,(None,set(),0))
        flat=bundles[0][0];active=set().union(*bundles)
        available=prepaid | (active & retained)
        reference=2+int(old_flat!=flat)
        choices=[]
        for index,requirements in enumerate(bundles):
            choice=index-1
            work=2+sum(term not in available for term in requirements)
            debt=int(choice!=-1 and flat not in available)
            credit=self.credit+reference-work-debt+old_debt
            if credit<0:continue
            eager=self.policy=='insured-repeat' and hit>=0 and run>=2 and choice==hit
            # At equal total charge use a known hot child when its helper is ready.
            warm=choice>=0 and requirements[-1] in available
            rank=(not eager,-credit,not warm,choice<0 or choice!=hit,choice!=-1,choice)
            choices.append((rank,choice,work,debt,credit,requirements))
        _,choice,work,debt,self.credit,requirements=min(choices)
        self.work+=work;self.reference+=reference
        self.live[region]=flat,available.union(requirements),debt
        return choice


def choices(rule,parts):
    """Each candidate excludes a different occupied slot; ordinary_or_slots also validates routing."""
    out=[]
    for i,(mask,_) in enumerate(parts):
        others=(*parts[:i],*parts[i+1:])
        spec,ids=ordinary_or_slots(rule,others)
        out.append((spec,tuple(ids)))
    return out


def optimal_runs(events):
    """Rent a flat date for one extra block, or cover a warm-complement interval for two."""
    n=len(events)
    ends=[n-1]*4;future=[None]*4
    cost=[0]*(n+1);take=[None]*n
    for t in reversed(range(n)):
        row=events[t]
        best,decision=1+cost[t+1],(-1,t+1)
        for i,key in enumerate(row.ids):
            if key!=future[i]:
                ends[i]=t
                future[i]=key
            price=(0 if i in row.free else 2)+cost[ends[i]+1]
            if price<best:
                best,decision=price,(i,ends[i]+1)
        cost[t],take[t]=best,decision
    selected={}
    t=0
    while t<n:
        i,end=take[t]
        for j in range(t,end):selected[events[j].version]=i
        t=end
    return 2*n+cost[0],selected


class HotDigit(Canonical):
    def __init__(self,base,policy,*,plan=None):
        super().__init__(base,'radix4')
        self.policy=policy;self.plan=plan
        self.regions={}
        self.mandatory={}
        self.prepaid_prefix={}
        self.events=defaultdict(list)
        self.fixed=0;self.full=0
        self.decision_counts=defaultdict(int)
        self.balance=0
        self.sha=InsuredPrefixes(policy) if policy in ('insured','insured-repeat') else None

    def node(self,i,rule,parts):
        point=self.base.nodes[i]
        prefix=(rule.bit,point.address>>(self.base.layout.bits-rule.bit))
        physical=[(m,self.cache[v]) for m,v in parts]
        if len(parts)!=4:
            if len(parts)==3:
                self.mandatory[prefix]=tuple(parts)
            h=self.store.local(rule,physical)
            self.fixed+=2
            return h
        self.full+=1
        triples=tuple(tuple(v for j,(m,v) in enumerate(parts) if j!=s) for s in range(4))
        previous=self.mandatory.pop(prefix,None)
        old,counters,everfree,last,run=self.regions.get(prefix,(None,{},set(),-1,0))
        if previous:
            old_three=tuple(v for m,v in previous)
            missing=next(s for s in range(4) if (1<<s) not in dict(previous))
            self.prepaid_prefix[prefix]=missing,old_three[:2]
            for s in range(4):
                if tuple(x for j,x in enumerate(parts) if s!=j)==previous:
                    everfree.add((s,old_three))
        free=tuple(s for s in range(4) if (s,triples[s]) in everfree)
        paid_prefix=self.prepaid_prefix.get(prefix)
        pre=() if paid_prefix is None or triples[paid_prefix[0]][:2]!=paid_prefix[1] else (paid_prefix[0],)
        event=Event(i,triples,free,pre)
        if self.policy=='record':
            self.events[prefix].append(event)
        dirty=[k for k in range(4) if old is None or old[k]!=parts[k][1]]
        hit=dirty[0] if len(dirty)==1 else -1
        run=run+1 if hit==last and hit>=0 else 1
        specs=choices(rule,physical)
        warm=[j for j,spec in enumerate(specs) if spec in self.store.forks]
        selected=-1
        if self.policy in ('oracle','sha-opt'):
            selected=self.plan[i]
        elif self.sha is not None:
            selected=self.sha.select(prefix,event,hit,run)
        elif self.policy=='flat' or self.policy=='record':
            pass
        elif warm:
            selected=hit if hit in warm else warm[0]
        elif self.policy=='dual':
            counters={(j,triples[j]):counters.get((j,triples[j]),0)+1 for j in range(4)}
            ready=[j for j in range(4) if counters[j,triples[j]]>=2]
            if ready:selected=ready[0]
        elif self.policy in ('repeat','funded','last'):
            if self.policy=='last' or (hit>=0 and run>=2 and (self.policy!='funded' or self.balance>=1)):
                selected=hit
        else:raise ValueError('unknown four-child purchase policy')
        self.regions[prefix]=(tuple(v for _,v in parts),counters,everfree,hit,run)
        self.decision_counts['flat' if selected<0 else 'reuse' if selected in warm else 'buy']+=1
        if selected<0:
            return self.store.local(rule,physical)
        spec,ids=specs[selected]
        rest=self.store.fork(spec,ids)
        a,h=physical[selected]
        self.balance+=1 if selected in warm else -1
        return self.store.local(rule,sorted(((a,h),(15^a,rest)),key=lambda v:v[0]&-v[0]))

    def emit(self,v):
        stack=[(v,None)]
        while stack:
            j,at=stack.pop()
            if j in self.cache:continue
            item=self.base.nodes[j]
            if item.head is not None:
                self.cache[j]=self.store.leaf(item.key,item.head,known_digest=item.digest)
            elif at is None:
                rule,parts=self.parts(j);stack.append((j,(rule,parts)))
                stack.extend((n,None) for _,n in parts if n not in self.cache)
            else:
                self.cache[j]=self.node(j,*at)
        return self.cache[v]


def branch_blocks(store):
    return sum(2+(len(children)==4) for _,children in store.forks)
