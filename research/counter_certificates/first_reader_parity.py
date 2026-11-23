"""Query-independent parity advice under native whole-record/multiproof tariffs."""

from collections import Counter
from math import comb
from rank_page_cover import split_size
from packed_digit_runs import require


def volume(n,t):return sum(comb(n,i) for i in range(min(t,n)+1))


class Tariff:
    """Minimum native cost to learn all requested coordinates. Ordinary extra openings may replace a pricier digest."""
    def __init__(self,weights,signals,*,digest_bytes=32,held=()):
        require(0<signals<=len(weights) and all(type(w)is int and w>=0 for w in weights),'unsupported original row prices')
        self.n=len(weights);self.signals=signals;self.weights=tuple(weights);self.h=digest_bytes;self.held=frozenset(held)
        self.idle={};self.free_expansion={};self.expand={}
        def build(a,n):
            opaque=0 if (a,n) in self.held else self.h
            if n==1:expanded=weights[a];leaves=1<<a
            else:
                d=split_size(n);expanded,x=build(a,d);p,y=build(a+d,n-d);expanded+=p;leaves=x|y
            self.expand[a,n]=expanded<opaque
            if expanded<opaque:price,pad=expanded,leaves
            else:price,pad=opaque,0
            self.idle[a,n]=price;self.free_expansion[a,n]=pad
            return price,pad
        build(0,self.n)

    def plan(self,need):
        require(type(need)is int and 0<=need<1<<self.signals,'invalid original coordinates')
        if not need:return 0,0
        def walk(a,n,active):
            if not active:return self.idle[a,n],self.free_expansion[a,n]
            if n==1:return self.weights[a],1<<a
            d=split_size(n);left=active&((1<<d)-1);right=active>>d
            x,s=walk(a,d,left);y,t=walk(a+d,n-d,right)
            return x+y,s|t
        return walk(0,self.n,need)

    def evidence(self,need,literal,opaque,join):
        """Visit even entirely unstated children when deriving their digest is cheaper than sending it."""
        if not need:return None
        def walk(a,n,active):
            if not active and not self.expand[a,n]:return opaque(a,n)
            if n==1:return literal(a)
            d=split_size(n)
            return join(walk(a,d,active&((1<<d)-1)),walk(a+d,n-d,active>>d))
        return walk(0,self.n,need)

    def histogram(self):
        def walk(a,n):
            if n==1:return Counter({self.weights[a]:1}) if a<self.signals else Counter()
            d=split_size(n);left=walk(a,d);right=walk(a+d,n-d);h=Counter()
            for x,c in left.items():
                h[x+self.idle[a+d,n-d]]+=c
                for y,k in right.items():h[x+y]+=c*k
            for y,k in right.items():h[y+self.idle[a,d]]+=k
            return h
        out=walk(0,self.n);out[0]+=1;return out


def walsh(data):
    out=list(data);step=1
    while step<len(out):
        for base in range(0,len(out),2*step):
            for j in range(base,base+step):
                x,y=out[j],out[j+step]
                out[j],out[j+step]=x+y,x-y
        step*=2
    return out


def cover(family):
    """Build a small linear cover of an arbitrary nonempty public affordable-support family by greedy translates."""
    N=len(family);require(N>0 and N&(N-1)==0 and family[0],'invalid native support family')
    missed=[1-int(v) for v in family];basis=[]
    while any(missed):
        spectrum=walsh(missed)
        overlap=walsh([v*v for v in spectrum])
        # Forward Walsh is its own inverse up to N, so entries are N times intersection sizes.
        shift=min(range(1,N),key=overlap.__getitem__)
        lost=sum(missed);missed=[v&missed[i^shift] for i,v in enumerate(missed)]
        require(N*sum(missed)<=lost*lost and sum(missed)<lost,'linear cover failed to shrink')
        basis.append(shift)
    return tuple(basis)


def hamming_basis(m):
    """Use all nonzero syndrome columns once and duplicate as needed, reaching the one-probe lower at every m."""
    check=(m+1).bit_length()-1;period=(1<<check)-1
    basis=[]
    for i in range(m):
        label=1+i%period
        if i>=period or label&(label-1):
            vector=1<<i
            for j in range(check):
                if label>>j&1:vector|=1<<((1<<j)-1)
            basis.append(vector)
    return tuple(basis)


class Code:
    """Store exact cheapest raw correction for each coset, including its basis coefficients."""
    def __init__(self,m,basis,price):
        self.m=m;self.basis=tuple(basis);pivots={}
        def eliminate(v):
            coeff=0
            for k in reversed(sorted(pivots)):
                if v>>k&1:
                    a,u=pivots[k];v^=a;coeff^=u
            return v,coeff
        for j,v in enumerate(self.basis):
            require(type(v)is int and 0<v<1<<m,'invalid public parity vector')
            res,u=eliminate(v);require(res>0,'dependent parity advice basis')
            pivots[res.bit_length()-1]=res,u^(1<<j)
        self.unit=[eliminate(1<<j) for j in range(m)]
        self.best={}
        for e in range(1<<m):
            rest,scalar=self.reduction(e);cand=(price[e],e,scalar)
            if rest not in self.best or cand<self.best[rest]:self.best[rest]=cand

    def reduction(self,q):
        value=coefficient=0
        while q:
            bit=q&-q;i=bit.bit_length()-1;r,c=self.unit[i];value^=r;coefficient^=c;q^=bit
        return value,coefficient

    def encode(self,x):return sum(((x&v).bit_count()%2)<<i for i,v in enumerate(self.basis))

    def correction(self,q):
        require(type(q)is int and 0<=q<1<<self.m,'bad selector')
        res,coeff=self.reduction(q);_,chosen,extra=self.best[res]
        return chosen,coeff^extra

    def result(self,q,advice,raw_values):
        chosen,coeff=self.correction(q)
        require(type(advice)is int and 0<=advice<1<<len(self.basis),'wrong parity summary')
        return ((coeff&advice).bit_count()+(chosen&raw_values).bit_count())%2


def choices(m,weights,price,target):
    required=[p<=target for p in price];best=cover(required);d=len(best)
    top=sorted(range(m),key=lambda i:(-weights[i],i));coordinates=[1<<j for j in top[:d]]
    global_plus=[1<<j for j in top[:max(0,d-1)]]
    if d:global_plus+=[(1<<m)-1]
    choices={'native-cover':best,'expensive-coordinates':coordinates,'global-parity':global_plus,'no-advice':[],'all-bits':[1<<j for j in range(m)]}
    choices['one-coordinate']=hamming_basis(m)
    return {k:Code(m,g,price) for k,g in choices.items()}


def raw_bit(data):return sum(v.bit_count() for v in data)%2


def selector(data,m):
    wanted=(m+7)//8
    return int.from_bytes(data[-wanted:].rjust(wanted,b'\x00'),'little')&((1<<m)-1)
