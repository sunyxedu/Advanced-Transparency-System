"""Certify an external reordering with ordered hash streams and bounded verifier state."""

from hashlib import sha256
from struct import pack

from packed_digit_runs import require


class Tails:
    """Minimum increasing-chain partition online. Lane numbers run from highest to lowest tail."""
    def __init__(self):
        self.items=[]
    def insert(self,key):
        lo=0;hi=len(self.items)
        while lo<hi:
            mid=(lo+hi)//2
            if self.items[mid]>=key:lo=mid+1
            else:hi=mid
        if lo==len(self.items):self.items.append(key)
        else:self.items[lo]=key
        return lo


def coloring(order,ranks):
    tails=Tails()
    return {i:tails.insert(ranks[i]) for i in order}


def _digits(n,cap):
    size=1;d=0
    while size<n:size*=cap;d+=1
    return d


def _gather(order,labels,cap,d):
    out=[];unit=1
    for _ in range(d):
        order=sorted(order,key=lambda i:(labels[i]//unit)%cap)
        out.append(order);unit*=cap
    return out


def _runs(order,other_rank):
    result={};run=0;last=-1
    for i in order:
        v=other_rank[i]
        if v<last:run+=1
        result[i]=run;last=v
    return run+1,result


def _peel(src,dst,b):
    # I_(k+b-1) is contained in I_k composed with I_b. The pivot chain
    # separates the source-sorted suffix chains without disturbing the other k.
    rank={v:i for i,v in enumerate(src)}
    result=[]
    while dst!=src:
        tails=Tails();col={i:tails.insert(rank[i]) for i in dst};w=len(tails.items)
        result.append(dst)
        if w<=b:break
        pivot=w-b
        merged=[i for i in src if col[i]>pivot]
        out=[];at=0
        for v in dst:
            if col[v]>pivot:continue
            if col[v]==pivot:
                while at<len(merged) and rank[merged[at]]<rank[v]:
                    out.append(merged[at]);at+=1
            out.append(v)
        dst=out+merged[at:]
    return result[::-1]


def schedule(target,cap):
    """Each transition preserves order inside its b queues. Choose a constructive queue/run bound."""
    require(type(cap) is int and cap>=1,'invalid FIFO lane budget')
    n=len(target);require(sorted(target)==list(range(n)),'not a permutation of the source')
    source=list(range(n))
    if target==source:return []
    require(cap>1,'a single FIFO cannot change record order')
    ranks=[0]*n
    for pos,i in enumerate(target):ranks[i]=pos
    colors=coloring(source,ranks);width=max(colors.values())+1
    if width<=cap:return [target]
    tr,targets=_runs(target,source);sr,sources=_runs(source,ranks)
    choices=[(_digits(tr,cap),'target',0),(_digits(sr,cap),'source',0)]
    power=1
    for t in range(_digits(width,cap)):
        middle=(width+power-1)//power
        choices.append((2*t+(middle+cap-3)//(cap-1),'colors',t))
        power*=cap
    passes,method,t=min(choices)
    if method=='target':return _gather(source,targets,cap,passes)
    if method=='source':
        return _gather(target,sources,cap,passes)[:-1][::-1]+[target]
    left=_gather(source,colors,cap,t);right=_gather(target,colors,cap,t)
    first=left[-1] if left else source;last=right[-1] if right else target
    power=cap**t
    chunks=[];start=0
    while start<n:
        end=start+1;group=colors[first[start]]%power
        while end<n and colors[first[end]]%power==group:end+=1
        block=first[start:end];goal=last[start:end]
        chunks.append((block,_peel(block,goal,cap)))
        start=end
    mid=[]
    for j in range(max(len(orders) for _,orders in chunks)):
        stage=[]
        for base,orders in chunks:
            stage.extend(orders[min(j,len(orders)-1)] if orders else base)
        mid.append(stage)
    return left+mid+(right[:-1][::-1]+[target] if right else [])


def route_steps(target,cap):
    current=list(range(len(target)));steps=[]
    for order in schedule(target,cap):
        if order==current:continue
        ranks=[0]*len(order)
        for j,i in enumerate(order):ranks[i]=j
        lanes=coloring(current,ranks)
        require(max(lanes.values(),default=-1)<cap,'invalid bounded shuffle construction')
        steps.append((current,order,lanes));current=order
    return steps


class Banks:
    """The untrusted lane number may be different at every record; equality binds whole lane contents."""
    def __init__(self,limit):
        self.limit=limit;self.states={}
    def add(self,lane,value):
        require(type(lane) is int and 0<=lane<self.limit and type(value) is bytes,'invalid authenticated lane')
        if lane not in self.states:
            self.states[lane]=sha256(b'TLFIFO01'+pack('>I',lane))
        self.states[lane].update(pack('>Q',len(value)))
        self.states[lane].update(value)
    def seal(self):
        return {lane:x.digest() for lane,x in self.states.items()}


def make(source,target,cap):
    """Producer format: first-pass write routes, then each layer's read route, next write route and value."""
    steps=route_steps(target,cap)
    if not steps:
        lanes={i:0 for i in target};steps=[(list(range(len(source))),target,lanes)]
    before=bytes(steps[0][2][i] for i in range(len(source))) if cap<=256 else [steps[0][2][i] for i in range(len(source))]
    layers=[]
    for t,(_,out,route) in enumerate(steps):
        after=steps[t+1][2] if t+1<len(steps) else None
        layers.append([[route[i],after[i] if after is not None else 0,source[i]] for i in out])
    return [before,layers]


def checked_layers(seal,layers,cap):
    require(type(layers) is list and layers,'missing shuffle layers')
    for t,layer in enumerate(layers):
        incoming=Banks(cap);outgoing=Banks(cap)
        for lane,after,value in layer:
            incoming.add(lane,value)
            if t+1<len(layers):outgoing.add(after,value)
            else:
                require(after==0,'unexpected continuation route')
                yield value
        require(incoming.seal()==seal,'source and destination lanes differ')
        seal=outgoing.seal()


def validate(source,packet,cap):
    before,layers=packet;routes=iter(before);out=Banks(cap)
    for x in source:
        lane=next(routes,None)
        require(lane is not None,'missing original write route')
        out.add(lane,x)
    require(next(routes,None) is None,'unused original write routes')
    return list(checked_layers(out.seal(),layers,cap))
