"""Enumerate multikey posting incidence with known row counts and a known union of original positions."""

from math import comb


def subset_rank(n, positions):
    k=len(positions)
    if k>n//2:
        used=set(positions)
        return comb(n,k)-1-subset_rank(n,tuple(i for i in range(n) if i not in used))
    return sum(comb(x,i) for i,x in enumerate(positions,1))


def subset_at(n,k,rank):
    if not 0<=k<=n or not 0<=rank<comb(n,k):
        raise ValueError('invalid subset ordinal')
    if k>n//2:
        excepted=set(subset_at(n,n-k,comb(n,k)-1-rank))
        return tuple(i for i in range(n) if i not in excepted)
    chosen=[]
    stop=n-1
    for i in range(k,0,-1):
        lo,hi=i-1,stop
        while lo<hi:
            m=(lo+hi+1)//2
            if comb(m,i)<=rank:lo=m
            else:hi=m-1
        chosen.append(lo)
        rank-=comb(lo,i)
        stop=lo-1
    return tuple(reversed(chosen))


class _Remaining:
    def __init__(self,n):
        self.n=n
        self.new=bytearray([1])*n
        self.tree=[i&-i for i in range(n+1)]
        self.count=n

    def ordinal(self,p,fresh):
        n=p
        seen=0
        while n:
            seen+=self.tree[n]
            n-=n&-n
        return seen if fresh else p-seen

    def at(self,rank,fresh):
        if not 0<=rank<(self.count if fresh else self.n-self.count):
            raise ValueError('invalid incidence column ordinal')
        i=0
        step=1<<(self.n.bit_length()-1)
        while step:
            j=i+step
            if j<=self.n:
                c=self.tree[j] if fresh else (j&-j)-self.tree[j]
                if c<=rank:
                    rank-=c
                    i=j
            step//=2
        return i

    def take(self,positions):
        for p in positions:
            if not self.new[p]:
                raise ValueError('column was already covered')
            self.new[p]=0
            self.count-=1
            i=p+1
            while i<=self.n:
                self.tree[i]-=1
                i+=i&-i


class CountingLimit(ValueError):
    pass


class Incidence:
    def __init__(self,columns,counts,*,max_states=None):
        self.n=columns
        self.counts=tuple(counts)
        if (type(columns) is not int or columns<0 or any(type(k) is not int or not 1<=k<=columns for k in self.counts)
                or sum(self.counts)<columns):
            raise ValueError('infeasible native group sizes and union')
        self.disjoint=sum(self.counts)==columns
        self.free=not self.disjoint and columns in self.counts
        remaining=columns
        self.radices=[]
        if self.disjoint or self.free:
            total=1
            for k in self.counts:
                number=comb(remaining,k)
                total*=number
                self.radices.append(number)
                if self.disjoint:
                    remaining-=k
            self.total=total
            self.states=0
            return
        self.table=[None]*(len(self.counts)+1)
        self.table[-1]={0:1}
        possible=sum(self.counts)
        remaining=0
        self.states=1
        for i in range(len(self.counts)-1,-1,-1):
            k=self.counts[i]
            remaining+=k
            lo,hi=max(0,columns-(possible-remaining)),min(columns,remaining)
            self.states+=hi-lo+1
            if max_states is not None and self.states>max_states:
                raise CountingLimit('incidence counting exceeds installed state budget')
            row={}
            for u in range(lo,hi+1):
                row[u]=sum(weight for z,tail,ways,weight in self._options(i,u))
            self.table[i]=row
        self.total=self.table[0][columns]
        if not self.total:
            raise ValueError('no complete incidence assignment')

    def _options(self,i,u):
        k=self.counts[i]
        future=self.table[i+1]
        for z in range(max(0,k-(self.n-u),u-max(future)),min(k,u,u-min(future))+1):
            tail=future.get(u-z,0)
            if tail:
                ways=comb(self.n-u,k-z)
                yield z,tail,ways,comb(u,z)*ways*tail

    def rank(self,groups):
        if len(groups)!=len(self.counts):
            raise ValueError('incorrect number of posting groups')
        avail=_Remaining(self.n)
        total=0
        for i,(row,k) in enumerate(zip(groups,self.counts)):
            if len(row)!=k or any(not 0<=x<self.n for x in row) or any(a>=b for a,b in zip(row,row[1:])):
                raise ValueError('invalid concrete posting subset')
            if self.free:
                total=total*self.radices[i]+subset_rank(self.n,row)
                continue
            new=[x for x in row if avail.new[x]]
            old=[x for x in row if not avail.new[x]]
            nr=subset_rank(avail.count,[avail.ordinal(x,True) for x in new])
            if self.disjoint:
                if old:raise ValueError('overlapping incidence in a bijective assignment')
                total=total*self.radices[i]+nr
            else:
                prior=subset_rank(self.n-avail.count,[avail.ordinal(x,False) for x in old])
                for z,tail,ways,amount in self._options(i,avail.count):
                    if z==len(new):
                        total+=(nr*ways+prior)*tail
                        break
                    total+=amount
                else:raise ValueError('subset cannot complete the advertised union')
            avail.take(new)
        if not self.free and avail.count:
            raise ValueError('incomplete union')
        return total

    def at(self,ordinal):
        if type(ordinal) is not int or not 0<=ordinal<self.total:
            raise ValueError('invalid joint incidence ordinal')
        avail=_Remaining(self.n)
        result=[]
        if self.free or self.disjoint:
            digits=[0]*len(self.radices)
            for i in range(len(digits)-1,-1,-1):
                ordinal,digits[i]=divmod(ordinal,self.radices[i])
            for k,a in zip(self.counts,digits):
                row=subset_at(self.n if self.free else avail.count,k,a)
                if self.disjoint:
                    row=tuple(avail.at(x,True) for x in row)
                    avail.take(row)
                result.append(row)
        else:
            for i,k in enumerate(self.counts):
                for z,tail,ways,amount in self._options(i,avail.count):
                    if ordinal>=amount:
                        ordinal-=amount
                        continue
                    number,ordinal=divmod(ordinal,tail)
                    nr,prior=divmod(number,ways)
                    old=tuple(avail.at(x,False) for x in subset_at(self.n-avail.count,k-z,prior))
                    new=tuple(avail.at(x,True) for x in subset_at(avail.count,z,nr))
                    result.append(tuple(sorted((*old,*new))))
                    avail.take(new)
                    break
                else:raise ValueError('invalid incidence suffix ordinal')
        return tuple(result)


def allocation(radices,extra,weights=None):
    """Optimal fixed rectangular per-root trial caps under an additive budget, including joint byte packing."""
    radices=tuple(radices)
    weights=(1,)*len(radices) if weights is None else tuple(weights)
    if (type(extra) is not int or extra<0 or len(weights)!=len(radices) or
        any(type(n) is not int or n<1 for n in (*radices,*weights))):
        raise ValueError('invalid native search budget')
    old=[1]*(extra+1)
    traces=[]
    for n,w in zip(radices,weights):
        choices=[]
        v=1
        while v<=min(n,1+extra//w):
            h=(n+v-1)//v
            choices.append((v,h))
            if h==1:break
            v=(n-1)//(h-1)+1
        now=[]; trace=[]
        for b in range(extra+1):
            cost,v=min((old[b-w*(v-1)]*h,v) for v,h in choices if w*(v-1)<=b)
            now.append(cost);trace.append(v)
        old=now;traces.append(trace)
    b=extra
    caps=[0]*len(weights)
    for i in range(len(weights)-1,-1,-1):
        caps[i]=traces[i][b]
        b-=weights[i]*(caps[i]-1)
    return tuple(caps),old[extra]


def hints(ordinals,radices,caps):
    if len(ordinals)!=len(radices) or len(caps)!=len(radices):
        raise ValueError('wrong joint hint dimensions')
    value=0;space=1
    for r,n,m in zip(ordinals,radices,caps):
        if not 0<=r<n or not 1<=m<=n:
            raise ValueError('invalid cutoff rank')
        ways=(n+m-1)//m
        value=value*ways+r//m
        space*=ways
    return value.to_bytes(((space-1).bit_length()+7)//8,'big')


def ranges(wire,radices,caps):
    ways=[(n+m-1)//m for n,m in zip(radices,caps,strict=True)]
    space=1
    for h in ways: space*=h
    if type(wire) is not bytes or len(wire)!=((space-1).bit_length()+7)//8:
        raise ValueError('incorrect joint hint size')
    hint=int.from_bytes(wire,'big')
    if hint>=space:
        raise ValueError('noncanonical joint hint')
    result=[]
    for n,m,h in reversed(tuple(zip(radices,caps,ways))):
        hint,digit=divmod(hint,h)
        result.append(range(digit*m,min(n,(digit+1)*m)))
    return tuple(reversed(result))
