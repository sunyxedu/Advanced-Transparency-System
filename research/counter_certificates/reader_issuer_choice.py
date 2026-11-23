"""Select genuinely licensed historical views jointly with a complete replay prefix."""

from packed_digit_runs import require


def optimize(cutoffs, keys, programs, directory, licence, raw_cost):
    m=len(cutoffs)
    count=len(licence)
    require(count and not count&(count-1) and len(keys)==len(programs)==m,'invalid view menu')
    width=count.bit_length()-1
    # A finite sentinel larger than every possible sum; counters distinguish absent choices.
    inf=1+sum(licence)+sum(sum(row) for row in directory.values())+sum(sum(v for v in row if v is not None) for row in programs)
    state={}
    by_key={}
    for j,k in enumerate(keys):
        by_key.setdefault(k,[]).append(j)
    def minima(row):
        best=[inf]*count
        for mask in range(1,count):
            bit=mask&-mask
            value=row[bit.bit_length()-1]
            best[mask]=min(best[mask^bit],inf if value is None else value)
        return best

    for k in set(keys):
        ds=directory[k]
        require(len(ds)==width and all(v>=0 for v in ds),'bad native directory prices')
        total=[0]*count
        for mask in range(1,count):
            bit=mask&-mask
            total[mask]=total[mask^bit]+ds[bit.bit_length()-1]
        state[k]=[total,[0]*count,None]
    expires={}
    for j,end in enumerate(cutoffs):
        row=programs[j]
        require(end>0 and len(row)==width and all(v is None or v>=0 for v in row),'bad native program price')
        total,missing,_=state[keys[j]]
        for mask,v in enumerate(minima(row)):
            if v==inf:
                missing[mask]+=1
            else:
                total[mask]+=v
        expires.setdefault(end,[]).append(j)
    def profile(k):
        total,missing,_=state[k]
        fees=[v if not missing[mask] else inf for mask,v in enumerate(total)]
        for i in range(width):
            bit=1<<i
            for base in range(0,count,bit*2):
                for a in range(base,base+bit):
                    fees[a+bit]=min(fees[a+bit],fees[a])
        return fees

    group=list(licence)
    bad=[0]*count
    def replace(k):
        earlier=state[k][2]
        fees=profile(k)
        for mask,v in enumerate(fees):
            if earlier is not None:
                if earlier[mask]==inf:
                    bad[mask]-=1
                else:
                    group[mask]-=earlier[mask]
            if v==inf:
                bad[mask]+=1
            else:
                group[mask]+=v
        state[k][2]=fees
    for k in state:
        replace(k)
    best=None
    curve={}
    for h in [0,*sorted(expires)]:
        changed=set()
        for j in expires.get(h,()):
            k=keys[j];changed.add(k)
            total,missing,_=state[k]
            for mask,v in enumerate(minima(programs[j])):
                if v==inf:
                    missing[mask]-=1
                else:
                    total[mask]-=v
        for k in changed:
            replace(k)
        available=[(v,mask) for mask,v in enumerate(group) if not bad[mask]]
        if available:
            fee,mask=min(available)
            point=fee+raw_cost(h),h,mask
            if best is None or point<best:
                best=point
            curve[h]=point[0]
    require(best is not None,'no feasible original source plan')
    cost,h,viewmask=best
    selected=[None]*m
    for k in state:
        jobs=[j for j in by_key[k] if cutoffs[j]>h]
        if not jobs:
            continue
        options=None
        mask=viewmask
        while True:
            views=[i for i in range(width) if mask>>i&1]
            choices=[min(((programs[j][i],i) for i in views if programs[j][i] is not None),default=None)
                     for j in jobs]
            if all(x is not None for x in choices):
                candidate=sum(directory[k][i] for i in views)+sum(x[0] for x in choices),[x[1] for x in choices]
                if options is None or candidate<options:
                    options=candidate
            if not mask:
                break
            mask=(mask-1)&viewmask
        require(options is not None,'cannot recover chosen native scopes')
        for j,i in zip(jobs,options[1],strict=True):
            selected[j]=i
    return cost,h,viewmask,selected,curve
