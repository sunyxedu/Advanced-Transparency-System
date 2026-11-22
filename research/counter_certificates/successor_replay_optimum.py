"""Joint integral optimization of chain boundaries, extra original hashes and shared Merkle frontiers."""

from bisect import bisect_left
from math import inf

from extended_successor import key_code
from rank_page_cover import split_size


class Model:
    def __init__(self):
        self.price=[];self.lower=[];self.upper=[]
        self.coeffs=[];self.rows=[];self.cols=[];self.lo=[];self.hi=[]
        self.zero=self.var(0,0);self.one=self.var(1,1)
    def var(self,lo=0,hi=1,price=0):
        i=len(self.price);self.price.append(price);self.lower.append(lo);self.upper.append(hi);return i
    def pay(self,i,v):self.price[i]+=v
    def row(self,x,lo=-inf,hi=inf):
        j=len(self.lo);self.lo.append(lo);self.hi.append(hi)
        for i,c in x:
            self.rows.append(j);self.cols.append(i);self.coeffs.append(c)
    def both(self,a,b):
        if self.zero in (a,b):return self.zero
        if a==self.one:return b
        if b==self.one or a==b:return a
        z=self.var()
        # It only supplies a discount if all descendants really were replayed.
        self.row([(z,1),(a,-1)],hi=0);self.row([(z,1),(b,-1)],hi=0)
        return z
    def either(self,a,b):
        if self.one in (a,b):return self.one
        if a==self.zero:return b
        if b==self.zero or a==b:return a
        z=self.var()
        self.row([(z,1),(a,-1)],lo=0);self.row([(z,1),(b,-1)],lo=0)
        self.row([(z,1),(a,-1),(b,-1)],hi=0)
        return z
    def solve(self,limit):
        import numpy as np
        from scipy.optimize import Bounds,LinearConstraint,milp
        from scipy.sparse import coo_matrix
        matrix=coo_matrix((self.coeffs,(self.rows,self.cols)),shape=(len(self.lo),len(self.price))).tocsc()
        arg=dict(mip_rel_gap=0.0,presolve=True)
        if limit is not None:arg['time_limit']=limit
        res=milp(np.asarray(self.price,dtype=float),integrality=np.ones(len(self.price)),
                 bounds=Bounds(self.lower,self.upper),constraints=LinearConstraint(matrix,self.lo,self.hi),options=arg)
        if res.x is None:raise ValueError('no verified feasible chain schedule: '+res.message)
        x=np.rint(res.x).astype(int)
        if not (np.all(x>=self.lower) and np.all(x<=self.upper) and np.all(matrix@x>=np.asarray(self.lo)-1e-7)
                and np.all(matrix@x<=np.asarray(self.hi)+1e-7)):raise ArithmeticError('fractional or invalid chain schedule')
        score=int(np.dot(self.price,x));dual=res.mip_dual_bound
        bound=int(np.ceil(float(dual)-1e-6)) if dual is not None and np.isfinite(dual) else None
        return x,dict(score=score,lower_bound=bound,optimal=bound==score,solver_status=res.message,
                      variables=len(self.price),constraints=len(self.lo),nodes=res.mip_node_count)


def tree(model,n,anchors,eligible,word,work):
    """An inactive child of an active fork is exactly one disclosed or reconstructed frontier subtree."""
    ranked=sorted(anchors.keys()|eligible.keys())
    if not ranked:return
    def visit(a,w,l,r):
        if l==r:return model.zero,model.zero
        if w==1:return anchors.get(a,model.zero),eligible.get(a,model.zero)
        m=split_size(w);j=bisect_left(ranked,a+m,l,r)
        left,x=visit(a,m,l,j);right,y=visit(a+m,w-m,j,r)
        top=model.either(left,right)
        model.pay(top,2*work)
        for child,full,sz in ((left,x,m),(right,y,w-m)):
            if child==top:continue
            model.pay(top,32);model.pay(child,-32)
            discount=32-2*word-work*(4*sz-2)
            if full!=model.zero and discount>0:
                z=model.var(price=-discount)
                model.row([(z,1),(full,-1)],hi=0)
                model.row([(z,1),(child,1),(top,-1)],hi=0)
        return top,model.both(x,y)
    visit(0,n,0,len(ranked))


def integer_optimum(instance,*,hash_price=0,seconds=None,external=()):
    if type(hash_price) is not int or hash_price<0:raise ValueError('nonnegative integral hash tariff required')
    model=Model();ix=instance.index;w=instance.w;names=instance.names
    edges={};sites={};occ={};heads={};avail={};ghost={}
    absent=set(instance.absence.values())
    for k,bands in instance.mandatory.items():
        ps=ix.by_key[k];n=len(ps)
        need={i for a,b in bands for i in range(a,b)}
        gaps={a for a,b in bands if a==b}
        es=[model.var(int(j in need),1,price=w+2*hash_price) for j in range(n)]
        vs=[model.var(int(j in gaps),1) for j in range(n+1)]
        edges[k],sites[k]=es,vs
        for j,v in enumerate(vs):
            prev=es[j-1] if j else model.zero
            after=es[j] if j<n else model.zero
            if j:model.row([(v,1),(prev,-1)],lo=0)
            if j<n:model.row([(v,1),(after,-1)],lo=0)
            a=model.var()
            model.row([(a,1),(v,-1),(after,1)],lo=0,hi=0)
            # A start costs its coordinate and segment length plus an old opaque state unless genesis.
            cost=2*w+32*(j>0);model.pay(v,cost);model.pay(prev,-cost)
            if j<n:
                p=ps[j];i=ix.occ_id[k,p]
                occ[i]=a;avail[i]=es[j]
                model.pay(a,1+2*w+2*hash_price)
                if p not in instance.output and p not in instance.known:
                    if p not in ghost:ghost[p]=model.var(price=32)
                    model.row([(es[j],1),(ghost[p],-1)],hi=0)
            else:
                i=ix.head_id[k]
                model.pay(a,1+w+len(key_code(ix.next[k],names)))
                if k in absent:
                    heads[i]=model.one
                    model.pay(a,-instance.gap_row_cost(k))
                else:heads[i]=a
    for k in absent:
        i=ix.head_id.get(k,0);heads[i]=model.one
        model.pay(model.one,instance.gap_row_cost(k))
    for i,v in heads.items():model.pay(v,hash_price*(1 if not ix.names and i==0 else 2))
    for p,k in external:
        if hash_price or k in instance.mandatory or (k,p) not in ix.occ_id:
            raise ValueError('external BI prefix is restricted to independent byte-priced source facts')
        avail[ix.occ_id[k,p]]=model.one
    tree(model,len(ix.rows),occ,avail,w,hash_price)
    tree(model,len(ix.names)+1,heads,{},w,hash_price)
    x,info=model.solve(seconds)
    result={}
    for k,vs in sites.items():
        spans=[];es=edges[k];j=0
        while j<len(vs):
            if not x[vs[j]]:
                j+=1;continue
            start=j
            while j<len(es) and x[es[j]]:j+=1
            spans.append((start,j));j+=1
        result[k]=spans
    return result,info


def solve(instance,*,hash_price=0,seconds=None,external=()):
    if len(instance.mandatory)<=2 and (not external or not hash_price):
        from ordered_successor_replay import solve as ordered
        return ordered(instance,hash_price=hash_price,external=external)
    return integer_optimum(instance,hash_price=hash_price,seconds=seconds,external=external)


def cost(work,instance,hash_price):
    before=work['wire_bytes']-72-work['body_bytes']-instance.w*len(instance.names)
    occ=work['immutable_points'];term=work['terminal_points']
    oi=(work['transmitted_occurrence_hashes']+work['derived_frontiers']+occ-1) if occ else 0
    ti=(work['transmitted_terminal_hashes']+term-1) if term else 0
    h=2*(work['edges']+occ+term+oi+ti)+4*work['derived_points']-2*work['derived_frontiers']
    if not instance.index.names and term:h-=1
    return before+hash_price*h
