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


def schedule(target,cap):
    """target is a permutation of source ordinals. Each transition preserves order inside each lane."""
    require(type(cap) is int and cap>=2,'at least two reorder lanes are required')
    n=len(target);require(sorted(target)==list(range(n)),'not a permutation of the source')
    source=list(range(n))
    if target==source:return []
    ranks=[0]*n
    for pos,i in enumerate(target):ranks[i]=pos
    colors=coloring(source,ranks);width=max(colors.values())+1
    def powerdigits(k):
        steps=0;size=1
        while size<k:steps+=1;size*=cap
        return steps
    d=powerdigits(width);direct=powerdigits(n)
    if direct<2*d-1:
        orders=[];current=source
        unit=1
        for _ in range(direct):
            current=sorted(current,key=lambda i:(ranks[i]//unit)%cap);orders.append(current)
            unit*=cap
        return orders
    def gather(order):
        out=[];unit=1
        for _ in range(d-1):
            order=sorted(order,key=lambda i:(colors[i]//unit)%cap)
            unit*=cap;out.append(order)
        return out
    left=gather(source);right=gather(target)
    return left+right[::-1]+[target]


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
