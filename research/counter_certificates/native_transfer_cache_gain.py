"""Historical cache marginals for separately transferable point paths, using one memo for the batch."""

from fractions import Fraction
from math import comb
from packed_digit_runs import require


class TransferJobs:
    def __init__(self,children,roots,k,*,distinct=False,exact=False,weights=None):
        require(type(k) is int and k>=1,"invalid historical batch width")
        self.child=children;self.k=k;self.nroots=sum(v>=0 for v in roots)
        self.size=[];self.parents=[[] for _ in children]
        for u,cs in enumerate(children):
            require(not cs or len(cs)==2 and all(0<=v<u for v in cs) and cs[0]!=cs[1],"invalid immutable node")
            self.size.append(sum(self.size[v] for v in cs) if cs else 1)
            for v in cs:self.parents[v].append(u)
        self.weights=list(weights) if weights is not None else [1]*len(children)
        rational=Fraction if exact else lambda x,y:x/y
        self.mom=[[0]*(k+1) for _ in children]
        self.initial=[[0]*(k+1) for _ in children]
        self.powers=[[s**j for j in range(k+1)] for s in self.size]
        self.draws={}
        for r in roots:
            if r<0:continue
            s=self.size[r]
            if s not in self.draws:
                if distinct:
                    co=[1]
                    for j in range(min(k,s)):
                        a=rational(1,s-j)
                        co=[(co[l] if l<len(co) else 0)-(a*co[l-1] if l else 0) for l in range(len(co)+1)]
                    co+=([0]*(k+1-len(co)))
                else:co=[rational((-1)**j*comb(k,j),s**j) for j in range(k+1)]
                self.draws[s]=co,self.shift(co,s)
            for j,c in enumerate(self.draws[s][0]):self.mom[r][j]+=c
            for j,c in enumerate(self.draws[s][1]):self.initial[r][j]+=c
        for u in reversed(range(len(children))):
            for v in children[u]:
                for j,c in enumerate(self.mom[u]):self.mom[v][j]+=c
        self.bound=[self.shift(m,s) for m,s in zip(self.mom,self.size,strict=True)]

    def shift(self,co,s):
        # Horner composition by s-X uses no divisions, including over the exact rational model.
        result=[co[-1]]
        for c in reversed(co[:-1]):
            result=[s*result[0]+c,*[s*result[j]-result[j-1] for j in range(1,len(result))],-result[-1]]
        return result

    def factors(self,selected):
        above=[v.copy() for v in self.initial]
        work=[[w*x for x in p] for w,p in zip(self.weights,self.powers,strict=True)]
        for u in reversed(range(len(self.child))):
            src=self.bound[u] if u in selected else above[u]
            for v in self.child[u]:
                for j,a in enumerate(src):above[v][j]+=a
        for u,cs in enumerate(self.child):
            for v in cs:
                if v not in selected:
                    for j,w in enumerate(work[v]):work[u][j]+=w
        return above,work

    def cost(self,selected):
        above,_=self.factors(selected)
        return sum(w*(self.mom[i][0]-sum(a*p for a,p in zip(above[i],self.powers[i],strict=True)))
                   for i,w in enumerate(self.weights) if i not in selected)

    def gains(self,selected):
        above,work=self.factors(selected)
        return [0 if i in selected else sum((b-a)*w for a,b,w in zip(above[i],self.bound[i],work[i],strict=True))
                for i in range(len(work))]

    def greedy(self,limit,*,pinned=(),check=False):
        from heapq import heapify,heappop,heappush
        held=set(pinned);order=[];saved=[];changed=retry=0
        above,work=self.factors(held)
        def delta(u):
            return [b-a for a,b in zip(above[u],self.bound[u],strict=True)]
        def value(u):
            return max(0,sum(a*w for a,w in zip(delta(u),work[u],strict=True)))
        queue=[(-value(u),u) for u in range(len(work)) if u not in held];heapify(queue)
        while queue and len(order)<limit:
            _,u=heappop(queue);gain=value(u)
            if queue and -gain>queue[0][0]:
                heappush(queue,(-gain,u));retry+=1;continue
            if check:require(gain==max(self.gains(held)),"incorrect independently transferable greedy choice")
            d=delta(u);removed=work[u];held.add(u);order.append(u);saved.append(gain)
            pending=list(self.child[u])
            while pending:
                v=pending.pop()
                if v in held:continue
                for j,x in enumerate(d):above[v][j]+=x
                pending.extend(self.child[v]);changed+=1
            pending=list(self.parents[u])
            while pending:
                v=pending.pop()
                if v in held:continue
                for j,x in enumerate(removed):work[v][j]-=x
                pending.extend(self.parents[v]);changed+=1
        return order,saved,dict(changed_factors=changed,requeued_upper_bounds=retry)


def width_independent(children,roots,selected,k=1,*,weights=None,distinct=False):
    """Exact interval/difference evaluator on small trees, with a different query width allowed at every date."""
    from collections import defaultdict
    from native_point_cache_gain import contiguous_spans
    span,dates=contiguous_spans(children,roots)
    sizes=[];hist=[];total=[]
    if weights is None:weights=[1]*len(children)
    for u,cs in enumerate(children):
        size=sum(sizes[v] for v in cs) if cs else 1;sizes.append(size)
        # Preserve zero-weight arguments for propagation from a retained ancestor.
        counts={size:weights[u]}
        for v in cs:
            for s,w in hist[v].items():counts[s]=counts.get(s,0)+(0 if v in selected else w)
        hist.append(counts);total.append(sum(counts.values()))
    ks=[k]*len(dates) if isinstance(k,int) else k
    require(len(ks)==len(dates) and all(type(x) is int and x>=1 for x in ks),"unknown historic query law")
    def no_hit(e,s):
        N=sizes[dates[e]];b=ks[e]
        return (Fraction(comb(N-s,min(b,N)),comb(N,min(b,N))) if distinct else Fraction(N-s,N)**b)
    events=defaultdict(list);above=[defaultdict(int) for _ in children];bound=[defaultdict(int) for _ in children]
    for e,r in enumerate(dates):
        for s in hist[r]:above[r][s]+=no_hit(e,sizes[r]-s)
    for u,desc in enumerate(hist):
        a,b=span[u]
        for s in desc:
            req=events[sizes[u]-s]
            req.extend(((a,u,s,-1),(b+1,u,s,1)))
    for delta,req in events.items():
        active=prev=0;prefix=Fraction(0)
        for e,u,s,sign in sorted(req):
            if e!=prev:
                if active:prefix+=sum(no_hit(t,delta) for t in range(prev,e))
                else:prefix=Fraction(0)
                prev=e
            bound[u][s]+=sign*prefix;active-=sign
    for u in reversed(range(len(children))):
        share=bound[u] if u in selected else above[u]
        for v in children[u]:
            for s in hist[v]:above[v][s]+=share[s]
    gain=[sum(w*(bound[u][s]-above[u][s]) for s,w in hs.items()) if u not in selected else 0
          for u,hs in enumerate(hist)]
    cost=sum(weights[u]*(span[u][1]-span[u][0]+1-above[u][sizes[u]])
             for u in range(len(children)) if u not in selected)
    return cost,gain
