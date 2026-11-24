"""Select exact historical /keys and backwards /values page prefixes over a compatible native state catalogue."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Offer:
    low: int
    high: int
    cost: int
    view: int
    pages: int


def offers(states,*,start=0):
    """Each state is (raw size, genuine /keys response, [(verified /values body, oldest position), ...])."""
    result=[]
    for e,(end,key,pages) in enumerate(states):
        require(start<end and type(key) is bytes,'invalid genuine key acquisition')
        fee=len(key)
        if not pages:
            result.append(Offer(start,end,fee,e,0))
        before=end
        for j,(page,first) in enumerate(pages,1):
            require(type(page) is bytes and start<=first<before,'nondecreasing native page cursor')
            before=first
            fee+=len(page)
            result.append(Offer(start if j==len(pages) else first,end,fee,e,j))
    return result


class Demand:
    def __init__(self,windows,whole):
        nonempty=sorted({(a,b) for a,b in windows if a<b},key=lambda item:(item[0],-item[1]))
        self.whole=whole
        spans=[]
        for a,b in nonempty:
            if whole:
                if not spans or b>spans[-1][1]:
                    spans.append((a,b))
            elif spans and a<=spans[-1][1]:
                spans[-1]=spans[-1][0],max(b,spans[-1][1])
            else:
                spans.append((a,b))
        self.starts=[a for a,_ in spans]
        self.ends=[b for _,b in spans]
        self.prefix=[0]
        for a,b in spans:
            self.prefix.append(self.prefix[-1]+b-a)
        self.total=len(spans) if whole else self.prefix[-1]

    def rank(self,x):
        i=bisect_right(self.ends,x)
        return self.prefix[i]+(max(0,x-self.starts[i]) if i<len(self.starts) else 0)

    def interval(self,a,b):
        if self.whole:
            return bisect_left(self.starts,a),bisect_right(self.ends,b)
        return self.rank(a),self.rank(b)


def minimum(windows,items,*,whole=False):
    """Return minimum nonnegative additive page-prefix cost and a reconstructible list of offers."""
    require(all(type(a) is int and type(b) is int and 0<=a<=b for a,b in windows),'invalid original windows')
    demand=Demand(windows,whole)
    if not demand.total:
        return 0,()
    by_end={}
    for item in items:
        require(type(item.cost) is int and item.cost>=0 and item.low<item.high,'invalid priced native page offer')
        a,b=demand.interval(item.low,item.high)
        if a<b:
            by_end.setdefault(b,[]).append((a,item))
    points=sorted({0,*by_end})
    require(points[-1]==demand.total,'no native state covers the latest requested position')
    width=1<<(len(points)-1).bit_length()
    inf=sum(v.cost for v in items)+1
    rmq=[(inf,0)]*(2*width)
    prior=[None]*len(points)
    def put(i,c):
        j=width+i
        rmq[j]=(c,i)
        while j>1:
            j//=2
            rmq[j]=min(rmq[2*j],rmq[2*j+1])
    def cheapest(l,r):
        l+=width;r+=width
        best=(inf,0)
        while l<r:
            if l&1:
                best=min(best,rmq[l]);l+=1
            if r&1:
                r-=1;best=min(best,rmq[r])
            l//=2;r//=2
        return best
    put(0,0)
    for i,b in enumerate(points[1:],1):
        value=inf
        for a,item in by_end[b]:
            cost,j=cheapest(bisect_left(points,a,0,i),i)
            if cost+item.cost<value:
                value=cost+item.cost
                prior[i]=j,item
        if value<inf:
            put(i,value)
    j=len(points)-1
    cost=rmq[width+j][0]
    require(cost<inf,'uncovered earlier original positions')
    selected=[]
    while j:
        j,item=prior[j]
        selected.append(item)
    return cost,tuple(reversed(selected))


def named_price(states,plan):
    keys={}
    pages=set()
    for item in plan:
        _,key,chain=states[item.view]
        keys[item.view]=len(key)
        pages.update(page for page,_ in chain[:item.pages])
    return sum(keys.values())+sum(map(len,pages))
