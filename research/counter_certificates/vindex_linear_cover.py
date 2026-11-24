"""Linear-word page-cover planning for a uint64 source grid and monotonically appended DP endpoints."""

from packed_digit_runs import require


def coordinate_order(values):
    if len(values)<256:
        return sorted(range(len(values)),key=values.__getitem__)
    order=list(range(len(values)))
    limit=max(values,default=0)
    for shift in range(0,limit.bit_length(),8):
        starts=[0]*256
        for v in values:
            starts[(v>>shift)&255]+=1
        total=0
        for j,count in enumerate(starts):
            starts[j],total=total,total+count
        result=[0]*len(order)
        for j in order:
            digit=(values[j]>>shift)&255
            result[starts[digit]]=j;starts[digit]+=1
        order=result
    return order


class AppendMin:
    """Leftmost minimum on an already appended interval, including an unfinished last block."""
    def __init__(self,length):
        self.width=max(1,length.bit_length())
        self.values=[]
        self.masks=[]
        self.complete=[]
        self.stack=[]

    def better(self,a,b):
        return a if (self.values[a],a)<=(self.values[b],b) else b

    def append(self,value):
        i=len(self.values)
        off=i%self.width
        base=i-off
        self.values.append(value)
        if not off:
            self.stack=[]
        mask=self.masks[-1] if off else 0
        while self.stack and self.values[self.stack[-1]]>value:
            mask^=1<<(self.stack.pop()-base)
        self.stack.append(i)
        self.masks.append(mask|1<<off)
        if off+1==self.width:
            b=len(self.complete)
            row=[self.stack[0]]
            half=1
            while 2*half<=b+1:
                row.append(self.better(self.complete[b-half][len(row)-1],row[-1]))
                half*=2
            self.complete.append(row)

    def within(self,l,r):
        base=r-r%self.width
        mask=self.masks[r] & (-1<<(l-base))
        return base+(mask&-mask).bit_length()-1

    def argmin(self,l,r):
        require(0<=l<r<=len(self.values),'missing earlier coverage state')
        a,b=l//self.width,(r-1)//self.width
        if a==b:
            return self.within(l,r-1)
        best=self.better(self.within(l,(a+1)*self.width-1),self.within(b*self.width,r-1))
        middle=b-a-1
        if middle:
            power=middle.bit_length()-1
            best=self.better(best,self.better(self.complete[a+(1<<power)][power],self.complete[b-1][power]))
        return best


def ranges(windows,offers,whole):
    request=sorted_windows(windows)
    if whole:
        # For a fixed start retain its widest original question. Then remove all dominated windows.
        maxwins=[]
        for a,b in request:
            if maxwins and maxwins[-1][0]==a:
                maxwins[-1]=(a,max(maxwins[-1][1],b))
            else:
                maxwins.append((a,b))
        spans=[]
        for a,b in maxwins:
            if not spans or b>spans[-1][1]:
                spans.append((a,b))
    else:
        spans=[]
        for a,b in request:
            if spans and a<=spans[-1][1]:
                spans[-1]=(spans[-1][0],max(b,spans[-1][1]))
            else:
                spans.append((a,b))
    sums=[0]
    for a,b in spans:
        sums.append(sums[-1]+b-a)
    total=len(spans) if whole else sums[-1]
    starts=coordinate_order([o.low for o in offers])
    ends=coordinate_order([o.high for o in offers])
    def translate(order,start):
        out=[0]*len(offers);j=0
        for idx in order:
            x=offers[idx].low if start else offers[idx].high
            if whole:
                while j<len(spans) and (spans[j][0]<x if start else spans[j][1]<=x):
                    j+=1
                out[idx]=j
            else:
                while j<len(spans) and spans[j][1]<=x:
                    j+=1
                out[idx]=sums[j]+(max(0,x-spans[j][0]) if j<len(spans) else 0)
        return out
    return total,starts,ends,translate(starts,True),translate(ends,False)


def sorted_windows(windows):
    require(all(type(a) is int and type(b) is int and 0<=a<=b<1<<64 for a,b in windows),'invalid bounded original window')
    return [windows[k] for k in coordinate_order([a for a,_ in windows]) if windows[k][0]<windows[k][1]]


def minimum(windows,offers,*,whole=False):
    windows=list(windows);offers=list(offers)
    require(all(type(o.cost) is int and o.cost>=0 and 0<=o.low<o.high<1<<64 for o in offers),
            'invalid native offer')
    total,left,right,lo,hi=ranges(windows,offers,whole)
    if total==0:
        return 0,()
    bounds=[0]
    groups=[[]]
    for j in right:
        if hi[j]<=lo[j]:
            continue
        if hi[j]!=bounds[-1]:
            bounds.append(hi[j]);groups.append([])
        groups[-1].append(j)
    require(bounds[-1]==total,'no native certificate covers the last demand')
    cursor=0
    for j in left:
        if hi[j]<=lo[j]:
            continue
        while bounds[cursor]<lo[j]:
            cursor+=1
        lo[j]=cursor
    high=sum(o.cost for o in offers)+1
    states=AppendMin(len(bounds))
    states.append(0)
    parent=[None]
    for i,items in enumerate(groups[1:],1):
        best=high;witness=None
        for j in items:
            if lo[j]<i:
                prev=states.argmin(lo[j],i)
                v=states.values[prev]+offers[j].cost
                if v<best:
                    best,witness=v,(prev,j)
        states.append(best);parent.append(witness)
    i=len(bounds)-1
    require(parent[i] is not None,'no complete historical coverage')
    chosen=[]
    while i:
        i,j=parent[i]
        chosen.append(offers[j])
    return states.values[-1],tuple(reversed(chosen))
