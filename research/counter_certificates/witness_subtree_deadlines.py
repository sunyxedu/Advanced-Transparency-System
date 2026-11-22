"""Minimum additional standard subtree cosignatures for a point-proof depth cap and individual publication deadlines."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from heapq import heappop,heappush

from packed_digit_runs import require
from vindex_history import uint


def valid(start,end):
    return uint(start) and uint(end) and start<=end and (start==end or start% (1<<(end-start-1).bit_length())==0)


def path_size(start,end,index):
    require(valid(start,end) and start<=index<end,'position outside a legal MTC subtree')
    depth=0
    while end-start>1:
        mid=start+(1<<((end-start-1).bit_length()-1));depth+=1
        if index<mid:end=mid
        else:start=mid
    return depth


def consistency_size(start,end,n):
    """Size of the standard subtree consistency proof to an already authenticated nonempty checkpoint."""
    require(valid(start,end) and uint(n) and end<=n,'incorrect reference checkpoint')
    if start==end:return 0
    lo=0;hi=n;known=True;steps=0
    while (lo,hi)!=(start,end):
        mid=lo+(1<<((hi-lo-1).bit_length()-1))
        if end<=mid:hi=mid
        elif mid<=start:lo=mid
        else:
            require(start==lo,'inconsistent absolute source alignment')
            lo=start=mid;known=False
        steps+=1
    return steps+int(not known)


def eligible_start(n,height):
    """The entire suffix of a free mandatory checkpoint whose native point paths fit the cap."""
    require(uint(n) and type(height) is int and 0<=height<=64,'invalid free checkpoint')
    first=0
    while n>1<<height:
        if height==0:return first+n
        width=1<<((n-1).bit_length()-1)
        first+=width;n-=width;height-=1
    return first


@dataclass(frozen=True,slots=True)
class Seal:
    time:int
    start:int
    end:int
    reference:int
    critical:int


@dataclass(slots=True)
class Plan:
    seals:list
    free:dict

    def retained(self):
        """The last undated signature for each touched tile also covers earlier paid-for rows in that tile."""
        return {s.start:s for s in self.seals}


def plan(heads,deadlines,height,*,free_heads=None):
    """heads are (available time,genuine reference size); free_heads are already accepted timestamped full checkpoints."""
    require(type(height) is int and 0<=height<=64 and heads and all(uint(t) and uint(n) and n>0 for t,n in heads)
            and all(t<u and n<m for (t,n),(u,m) in zip(heads,heads[1:])),'invalid original witness schedule')
    times,sizes=zip(*heads);last=sizes[-1];width=1<<height
    free_heads=set(sizes) if free_heads is None else set(free_heads)
    require(free_heads<=set(sizes),'unknown free reference')
    free_sizes=sorted(free_heads);observed=dict((n,t) for t,n in heads)
    require(all(uint(i) and i<last and uint(d) for i,d in deadlines.items()),'invalid requested leaf or deadline')
    grants={};seals=[]
    def issue(page,stop,critical):
        size=sizes[bisect_right(times,stop)-1]
        end=min(page+width,size)
        require(page<=critical<end and valid(page,end),'inadmissible selected subtree')
        seals.append(Seal(stop,page,end,size,critical))
    page=limit=critical=None
    for i,d in sorted(deadlines.items()):
        a=times[bisect_left(sizes,i+1)]
        require(a<=d,'no authenticated original source reference by the deadline')
        j=bisect_left(free_sizes,i+1)
        if j<len(free_sizes):
            n=free_sizes[j]
            if observed[n]<=d and path_size(0,n,i)<=height:
                grants[i]=n
                continue
        tile=(i//width)*width
        if limit is not None and (tile!=page or a>limit):
            issue(page,limit,critical);limit=None
        if limit is None or d<limit:page,limit,critical=tile,d,i
    if limit is not None:issue(page,limit,critical)
    return Plan(sorted(seals,key=lambda v:(v.time,v.start)),grants)


class OnlinePublisher:
    """Consume certified reference heads and new deadlines in real event order. No future reference is needed."""
    def __init__(self,height):
        require(type(height) is int and 0<=height<=64,'invalid proof-depth cap')
        self.height=height;self.width=1<<height
        self.time=-1;self.size=0;self.pending={};self.alarms=[]
        self.seals=[];self.free={}

    def _arm(self,tile):
        stack=self.pending.get(tile)
        if stack:heappush(self.alarms,(stack[-1][1],tile,stack[-1][2]))

    def _due(self,now):
        while self.alarms and self.alarms[0][0]<=now:
            due,tile,critical=heappop(self.alarms)
            stack=self.pending.get(tile)
            if stack and stack[-1][1:]==(due,critical):
                self.seals.append(Seal(due,tile,min(tile+self.width,self.size),self.size,critical))
                del self.pending[tile]

    def observe(self,time,size,demands,*,free):
        require(uint(time) and self.time<time and uint(size) and self.size<size and type(free) is bool,
                'reference must follow completed time and increase authenticated size')
        updates=sorted(demands.items())
        require(all(uint(i) and self.size<=i<size and uint(d) and time<=d for i,d in updates),
                'an item cannot wait for a reference later than its durable deadline')
        self._due(time-1)
        self.time,self.size=time,size
        changed=set()
        for i,d in updates:
            tile=i//self.width*self.width;stack=self.pending.setdefault(tile,[]);changed.add(tile)
            earliest=min((d,i),stack[-1][1:]) if stack else (d,i)
            stack.append((i,*earliest))
        if free:
            start=eligible_start(size,self.height)
            if start<size:
                tile=start//self.width*self.width;stack=self.pending.get(tile,[])
                changed.add(tile)
                while stack and stack[-1][0]>=start:self.free[stack.pop()[0]]=size
                if not stack:self.pending.pop(tile,None)
        for tile in changed:self._arm(tile)
        self._due(time)

    def tick(self,time):
        require(uint(time) and self.time<=time,'clock moved backwards')
        self._due(time);self.time=time
