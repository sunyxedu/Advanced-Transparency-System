"""Choose a fixed flat SHA slot order or a bounded set of writer-local prefix checkpoints."""

from collections import Counter

from flat_sha_midstate import blocks


def exposure(order,events):
    """Each event is (occupied, changed, header bytes, reusable). A changed early descriptor restarts at IV."""
    total=0
    for live,changed,h,reuse in events:
        if not changed:
            continue
        rank=0
        for i in order:
            if changed>>i&1:
                break
            rank+=live>>i&1
        total+=blocks(h+32*live.bit_count())-((h+32*rank)//64 if reuse else 0)
    return total


def best_order(m,events):
    if type(m) is not int or m<0:
        raise ValueError("invalid slot count")
    limit=1<<m
    groups={}
    events=tuple(events)
    for live,changed,h,reuse in events:
        if not 0<=live<limit or changed<0 or changed&~live or h<0:
            raise ValueError("wrong occupied or changed slots")
        if changed and reuse:
            groups.setdefault((live,h),Counter())[changed]+=1
    stages=[]
    for (live,h),counts in groups.items():
        # Number of updates wholly contained in each subset of live children.
        z=[0]*limit
        for changed,n in counts.items():
            z[changed]=n
        bit=1
        while bit<limit:
            for base in range(0,limit,2*bit):
                for i in range(base+bit,base+2*bit):
                    z[i]+=z[i-bit]
            bit*=2
        stages.append((live,h,z))
    value=[0]*limit;choice=[0]*limit
    for s in range(1,limit):
        rewards=[0]*m
        for live,h,z in stages:
            present=s&live
            k=present.bit_count()
            if not k or (h+32*k)//64==(h+32*(k-1))//64:
                continue
            visits=z[live&~s]
            while present and visits:
                b=present&-present
                rewards[b.bit_length()-1]+=visits
                present^=b
        sub=s;best=-1
        while sub:
            b=sub&-sub;i=b.bit_length()-1;sub^=b
            v=value[s^b]+rewards[i]
            if v>best:
                best=v;choice[s]=i
        value[s]=best
    order=[]
    s=limit-1
    while s:
        i=choice[s];order.append(i);s^=1<<i
    order.reverse()
    cost=exposure(order,events)
    overall=sum(blocks(h+32*l.bit_count()) for l,c,h,r in events if c)
    fixed=sum(h//64 for l,c,h,r in events if c and r)
    if cost!=overall-value[-1]-fixed:
        raise ArithmeticError("different common-prefix savings")
    return tuple(order),cost


def best_cuts(histogram,capacity):
    """Maximize saved groups of full blocks for unchanged layout and fixed cut positions, in O(KC) work."""
    if not histogram or type(capacity) is not int or capacity<0 or any(type(x) is not int or x<0 for x in histogram):
        raise ValueError("wrong distribution of unchanged prefix lengths")
    C=len(histogram)
    K=min(capacity,C-1)
    counts=[0]
    for n in histogram:
        counts.append(counts[-1]+n)
    prev=[None]*(C+1);prev[0]=0
    back=[]
    for _ in range(K+1):
        curr=[None]*(C+1);source=[None]*(C+1)
        hull=[];front=0
        for j in range(1,C+1):
            i=j-1
            if prev[i] is not None:
                a,b=i,prev[i]-i*counts[i]
                while len(hull)-front>=2:
                    aa,ab=hull[-2];ba,bb=hull[-1]
                    if (ab-bb)*(a-ba)<(bb-b)*(ba-aa):
                        break
                    hull.pop()
                hull.append((a,b))
            if front<len(hull):
                x=counts[j]
                while len(hull)-front>=2:
                    a,b=hull[front];c,d=hull[front+1]
                    if a*x+b>c*x+d:
                        break
                    front+=1
                a,b=hull[front];curr[j]=a*x+b;source[j]=a
        prev=curr;back.append(source)
    node=C;answer=[]
    for row in reversed(back):
        node=row[node]
        if node:
            answer.append(node)
    answer.reverse()
    return tuple(answer),prev[C]
