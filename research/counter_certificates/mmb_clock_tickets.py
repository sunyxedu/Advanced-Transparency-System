"""Public use intervals for the original chronological F-MMB's bounded-work evaluator."""

from collections import defaultdict

from packed_digit_runs import require


def lowbit(x):
    return x & -x


def fixed(v):
    kind,t,s=v
    return kind==1 and t==s


def birth(v):
    kind,a,s=v
    if kind==0:
        if s==1:return a+1
        return a+s+(3*s//8 if s>=8 else s//2)-1
    m=lowbit(a)
    if s==m:return a-(m//4 if m>=4 else 0)-1
    return a-(s//2 if s>=2 else 0)-1


def dependencies(v):
    kind,a,s=v
    if fixed(v) or (not kind and s==1):
        return ()
    if not kind:
        h=s//2
        return ((0,a,h),(0,a+h,h))
    if s==lowbit(a):
        return ((1,a-s,2*s),(0,a-3*s,2*s))
    return ((1,a,2*s),(0,a-2*s,s))


def consumers(v):
    kind,a,s=v
    if fixed(v):
        return ()
    if not kind:
        items=[(0,a//(2*s)*(2*s),2*s)]
        if s>=2:items.append((1,a+3*s//2,s//2))
        if lowbit(a+2*s)>s:items.append((1,a+2*s,s))
        return items
    if s==1:return ()
    return ((1,a,s//2),(1,a+s//2,s//2))


def events(n):
    """All native words created when the nth original leaf arrives, in evaluation order."""
    require(n>=1,'invalid append time')
    t=n+1;r=lowbit(t)
    out=[(0,n-1,1)]
    if (t//r)%8==3 and t>=11*r:out.append((0,t-11*r,8*r))
    if r<=2 and t>=3*r:out.append((0,t-3*r,2*r))
    future=t+r;width=2*r
    if lowbit(future)>=2*width:
        if lowbit(future)==2*width and future!=2*width:
            out.append((1,future,2*width))
        out.append((1,future,width))
    if r<=2 and t!=r:out.append((1,t,r))
    if r>=2:out.append((1,t,1))
    return out


def later(v):
    return sorted({birth(w) for w in consumers(v) if birth(w)>birth(v)})


def outward(n,local=0):
    return [(n,end,v) for v in events(n) if v[2]>local for end in later(v)]


def inward(n,local=0):
    return sorted({(birth(v),n,v) for goal in events(n) for v in dependencies(goal)
                   if not fixed(v) and v[2]>local and birth(v)<n})


def live(n,low=0,high=None):
    """Only O(1) candidates can be live at any one width, regardless of n."""
    if n==0:return set()
    if high is None:high=4*(n+1)
    result=set()
    w=1
    while w<=high:
        if w>low:
            center=n//w
            for j in range(max(0,center-5),center+5):
                a=j*w
                for kind in (0,1):
                    if kind and (not a or a==w):continue
                    v=(kind,a,w)
                    b=birth(v)
                    if b<=n:
                        for e in later(v):
                            if n<e:result.add((b,e,v))
        w*=2
    return result


def changes(m,n,local=0):
    """Old tickets that expire and new tickets pending after a nonempty jump."""
    require(0<=m<n,'invalid old or new endpoint')
    if n==m+1:
        return set(inward(n,local)),set(outward(n,local))
    k=n-m
    threshold=16*(1<<(k-1).bit_length())
    before={v for v in live(m,local,threshold) if v[1]<=n}
    after={v for v in live(n,local,threshold) if v[0]>m}
    # All larger life endpoints are multiples of this spacing in virtual time.
    spacing=threshold//8
    t=(m+2+spacing-1)//spacing*spacing
    if t<=n+1:
        now=t-1
        before.update(v for v in inward(now,max(local,threshold)) if v[0]<=m)
        after.update(v for v in outward(now,max(local,threshold)) if v[1]>n)
    return before,after


def push_order(t):
    a,b,v=t
    return a,-b,v


def pop_order(t):
    a,b,v=t
    return b,-a,tuple(-x for x in v)


class Coloring:
    def __init__(self,through,*,local=0,phases=False):
        self.through,self.local,self.phases=through,local,phases
        self.colors={}
        self.maximum=0
        buckets=defaultdict(list)
        self.planned_until=(1<<(through+1).bit_length())-2 if phases and through else through
        for b in range(1,self.planned_until+1):
            phase=(b+1).bit_length()-1 if phases else 0
            for ticket in outward(b,local):
                a,end,v=ticket
                s=v[2];step=max(1,s//8)
                require((a+1)%step==0 and (end+1)%step==0 and end-a<=3*s
                        and end+1<=2*(a+1),'ticket outside its calendar band')
                buckets[phase,s].append(ticket)
        for phase in sorted({p for p,_ in buckets}):
            edges=defaultdict(list)
            for _,s in sorted((z for z in buckets if z[0]==phase),reverse=True):
                step=max(1,s//8)
                for ticket in buckets[phase,s]:
                    a,b,_=ticket
                    used=0
                    for t in range(a+step,b,step):
                        for x,y,c in edges.get(t,()):
                            if x<a<y<b or a<x<b<y:used|=1<<c
                    c=((~used)&(used+1)).bit_length()-1
                    require(c>=0,'cannot allocate an authenticated lane')
                    self.maximum=max(self.maximum,c+1)
                    self.colors[ticket]=(phase%2,c)
                    edges[a].append((a,b,c));edges[b].append((a,b,c))

    def lane(self,ticket):
        phase,c=self.colors[ticket]
        return 2*c+phase if self.phases else c

    @property
    def lanes(self):
        return self.maximum*(2 if self.phases else 1)
