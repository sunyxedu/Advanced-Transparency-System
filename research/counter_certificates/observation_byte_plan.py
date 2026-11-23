"""Plan literal bytes and contiguous excluded-value classes for a checked original memory observation."""

from collections import deque
from fractions import Fraction

from packed_digit_runs import require


def symbols(mask):
    while mask:
        bit=mask & -mask
        yield bit.bit_length()-1
        mask-=bit


def lower_starts(raw,required,alphabet):
    """First legal left endpoint at every right endpoint. None requires the exact byte."""
    exact=-1
    last_value=[-1]*alphabet
    last_test=[-1]*alphabet
    for i,(x,mask) in enumerate(zip(raw,required,strict=True)):
        require(type(x) is int and 0<=x<alphabet,'invalid original symbol')
        last_value[x]=i
        exact=max(exact,min(i,last_test[x]))
        if mask is None:exact=i
        else:
            require(type(mask) is int and 0<=mask<1<<alphabet,'invalid equality observation')
            for c in symbols(mask):
                last_test[c]=i
                exact=max(exact,last_value[c])
        yield exact+1


def length_bands(n):
    lo,hi,price=1,64,1
    while lo<=n:
        yield lo,min(n,hi),price
        lo,hi,price=hi+1,hi*128,price+1


def union_mask(required,a,b):
    value=0
    for m in required[a:b]:
        require(m is not None,'literal-only input inside excluded span')
        value|=m
    return value


def plan(raw,required,*,alphabet=256,mask_bytes=1,literal_price=1,hidden_price=0):
    """Exact for length-coded alternating-choice records; adjacent masked runs may use different domains."""
    require(len(raw)==len(required) and type(mask_bytes) is int and mask_bytes>=0 and
            literal_price>=0 and hidden_price>=0,'invalid observation cost')
    n=len(raw);bands=list(length_bands(n));windows=[(deque(),deque()) for _ in bands]
    cost=[0]*(n+1);previous=[None]*(n+1)
    for j,bound in enumerate(lower_starts(raw,required,alphabet),1):
        best=None
        for (lo,hi,header),(visible,hidden) in zip(bands,windows,strict=True):
            i=j-lo
            if i<0:break
            for op,(q,price,base,left) in enumerate(((visible,literal_price,header,j-hi),
                                                    (hidden,hidden_price,header+mask_bytes,max(bound,j-hi)))):
                val=cost[i]-price*i
                while q and q[-1][0]>=val:q.pop()
                q.append((val,i))
                while q and q[0][1]<left:q.popleft()
                if q:
                    candidate=(base+price*j+q[0][0],op,q[0][1])
                    if best is None or candidate<best:best=candidate
        cost[j],op,i=best;previous[j]=(i,op)
    hidden=[];j=n
    while j:
        i,op=previous[j]
        if op:hidden.append((i,j,union_mask(required,i,j)))
        j=i
    return hidden[::-1],cost[-1]


def shared_set(raw,required,choices,weights=None):
    """Exact when the caller deliberately shares just one exclusion set over all hidden positions."""
    weights=weights if weights is not None else [1]*len(raw)
    require(len(raw)==len(required)==len(weights) and len(choices)<=20 and len(set(choices))==len(choices),
            'invalid exact shared-set instance')
    best=(-1,0)
    for subset in range(1<<len(choices)):
        mask=sum(1<<c for i,c in enumerate(choices) if subset>>i&1)
        score=sum(w for x,r,w in zip(raw,required,weights,strict=True)
                  if r is not None and r&~mask==0 and not (mask>>x)&1)
        best=max(best,(score,mask))
    return best


def guaranteed_set(raw,required,weights=None):
    """Derandomize the biased independent vertex choice for a shared exclusion mask."""
    weights=weights if weights is not None else [1]*len(raw)
    constraints=[(set(symbols(m)),x,w) for x,m,w in zip(raw,required,weights,strict=True)
                 if m is not None and not (m>>x)&1 and w>0]
    if not constraints:return 0,0
    d=max(len(pos) for pos,_,_ in constraints)
    p=Fraction(d,d+1);values=sorted(set().union(*(a|{b} for a,b,_ in constraints)))
    picked=set();denied=set()
    def expected():
        return sum(w*(p**len(a-picked))*(1-p if b not in denied else 1)
                   for a,b,w in constraints if not a&denied and b not in picked)
    for c in values:
        picked.add(c);on=expected();picked.remove(c);denied.add(c);off=expected()
        if on>off:
            denied.remove(c);picked.add(c)
    mask=sum(1<<c for c in picked)
    return int(expected()),mask
