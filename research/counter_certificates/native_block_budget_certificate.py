"""Resolve exact price breakpoints into hard native word budgets, proving primal and dual equality."""

from functools import lru_cache
from math import gcd
from native_block_price import priced
from native_complete_block_cache import forest_problem
from packed_digit_runs import require


def cap_bits(bits,n):
    return bits if bits.bit_length()<=n else bits&((1<<n)-1)


def sum_support(a,b,max_words):
    lo=a[0]+b[0]
    if not a[1] or not b[1] or lo>max_words:return (0,0)
    x,y=a[1],b[1];width=max_words-lo+1
    if x.bit_count()>y.bit_count():x,y=y,x
    if x==1:return lo,cap_bits(y,width)
    if y&(y+1)==0:x,y=y,x
    if x&(x+1)==0:
        wanted=min(x.bit_length(),width);steps=1
        while steps<wanted:
            add=min(steps,wanted-steps)
            y=cap_bits(y|(y<<add),width);steps+=add
        return lo,cap_bits(y,width)
    out=0
    while x:
        bit=x&-x;shift=bit.bit_length()-1
        if shift>=width:break
        out|=y<<shift;x-=bit
    return lo,cap_bits(out,width)


def union(a,b):
    if not a[1]:return b
    if not b[1]:return a
    if b[0]<a[0]:a,b=b,a
    return a[0],a[1]|(b[1]<<(b[0]-a[0]))


def has(s,k):return k>=s[0] and ((s[1]>>(k-s[0]))&1)!=0


def parts(a,b,n):
    if not a[1] or not b[1]:return None
    if a[1].bit_count()>b[1].bit_count():
        hit=parts(b,a,n);return None if hit is None else (hit[1],hit[0])
    low=max(0,n-(b[0]+b[1].bit_length()-1)-a[0]);x=a[1]>>low
    while x:
        bit=x&-x;i=low+a[0]+bit.bit_length()-1
        if i>n-b[0]:break
        if has(b,n-i):return i,n-i
        x-=bit
    return None


def support_at(jobs,compiled,prepaid,price_num,price_den,budget,*,leaves=True):
    _,_,roots,p,fixed=compiled
    p=[v*price_den for v in p]
    buy=[0]*len(p);skip=[0]*len(p);anc=[0];contexts=0
    def solve(v):
        nonlocal contexts
        anc.append(p[v]);cs=jobs.child[v]
        l=solve(cs[0]) if cs else None;r=solve(cs[1]) if cs else None
        paid=0 if v in prepaid else price_num
        take=paid+(l[-1]+r[-1] if cs else 0)
        anc.pop();out=[]
        for i,t in enumerate(anc):
            no=jobs.weights[v]*(p[v]-t)+(l[i]+r[i] if cs else 0)
            if v in prepaid:
                buy[v]|=1<<i;out.append(take)
            elif not cs and not leaves:
                skip[v]|=1<<i;out.append(no)
            else:
                if take<=no:buy[v]|=1<<i
                if no<=take:skip[v]|=1<<i
                out.append(min(no,take))
        contexts+=len(out)
        return out
    dual=price_den*fixed+sum(solve(r)[0] for r in roots)
    @lru_cache(None)
    def attainable(v,depth,anchor):
        cs=jobs.child[v]
        result=(0,0)
        for take in (False,True):
            if not ((buy[v] if take else skip[v])>>anchor)&1:continue
            next_anchor=depth if take else anchor
            fee=int(take and v not in prepaid)
            left=attainable(cs[0],depth+1,next_anchor) if cs else (0,1)
            right=attainable(cs[1],depth+1,next_anchor) if cs else (0,1)
            lo,bits=sum_support(left,right,budget-fee)
            result=union(result,(lo+fee,bits))
        return result
    prefixes=[(0,1)]
    for r in roots:prefixes.append(sum_support(prefixes[-1],attainable(r,1,0),budget))
    chosen=None;upper=prefixes[-1]
    if has(upper,budget):
        remaining=budget;todo=[];chosen=set()
        for i in reversed(range(len(roots))):
            a,b=parts(prefixes[i],attainable(roots[i],1,0),remaining)
            remaining=a;todo.append((roots[i],1,0,b))
        while todo:
            v,depth,anchor,count=todo.pop();cs=jobs.child[v];valid=False
            for take in (False,True):
                if not ((buy[v] if take else skip[v])>>anchor)&1:continue
                fee=int(take and v not in prepaid);next_anchor=depth if take else anchor
                left=attainable(cs[0],depth+1,next_anchor) if cs else (0,1)
                right=attainable(cs[1],depth+1,next_anchor) if cs else (0,1)
                split=parts(left,right,count-fee)
                if split is None:continue
                if fee:chosen.add(v)
                if cs:todo.extend(((cs[0],depth+1,next_anchor,split[0]),(cs[1],depth+1,next_anchor,split[1])))
                valid=True;break
            require(valid,"invalid recovered optimal cardinality witness")
        require(len(chosen)==budget and jobs.cost(chosen|prepaid)*price_den+price_num*budget==dual,
                "original native work does not attain the independently computed price bound")
    stats=dict(ancestor_contexts=contexts,reachable_states=attainable.cache_info().currsize,
               attainable_counts_at_most_budget=upper[1].bit_count())
    attainable.cache_clear()
    return dual,chosen,stats


def hard(jobs,budget,prepaid=(),*,leaves=True,compiled=None):
    prepaid=set(prepaid)
    if compiled is None:compiled=forest_problem(jobs,prepaid)
    eligible={v for v,b in enumerate(compiled[0]) if b and v not in prepaid and (leaves or jobs.child[v])}
    require(0<=budget<=len(eligible),"invalid actual word quota")
    cheap=jobs.cost(prepaid|eligible);costly=jobs.cost(prepaid);n1=len(eligible);n2=0
    upper=costly;feasible=set();steps=0
    if budget in (0,n1):
        return (cheap,eligible,cheap,{}) if budget else (costly,set(),costly,{})
    while True:
        require(n1>budget>n2,"inconsistent supporting line brackets")
        q=costly-cheap;b=n1-n2
        require(isinstance(q,int) and q>=0,"use exactly scaled integral native probabilities")
        d=gcd(q,b);q//=d;b//=d
        aligned,parent,roots,p,fixed=compiled
        wide=aligned,parent,roots,([v*b for v in p] if b!=1 else p),fixed*b
        val,s,_=priced(jobs,q,leaves=leaves,compiled=wide,prepaid=prepaid)
        k=len(s);native=b*val+q*k;edge=b*cheap+q*n1;steps+=1
        require(native<=edge,"price optimum above a known feasible bracket")
        if k<=budget and val<upper:upper,feasible=val,s
        if k==budget:return val,s,val,dict(prices=steps,price_num=q,price_den=b,reachable_without_ties=True)
        if native==edge:
            dual,tied,stats=support_at(jobs,compiled,prepaid,q,b,budget,leaves=leaves)
            require(dual==edge,"two price programs disagree on the entire supporting line")
            if tied is not None:
                value=jobs.cost(tied|prepaid);return value,tied,value,dict(prices=steps,price_num=q,price_den=b,**stats)
            from fractions import Fraction
            return upper,feasible,Fraction(dual-q*budget,b),dict(prices=steps,price_num=q,price_den=b,unsupported=True,**stats)
        require(n2<k<n1,"exact intersection failed to advance one supported size")
        if k>budget:n1,cheap=k,val
        else:n2,costly=k,val
