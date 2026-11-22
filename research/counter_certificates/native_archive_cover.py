"""Trade stored native digests against the fresh hashes needed for arbitrary detached sibling lists."""

from itertools import combinations
from math import ceil

from packed_digit_runs import require


class Requests:
    def __init__(self,children,free,proofs):
        """All structural identities are immutable. A proof lists the sibling terms that it must supply."""
        self.children=children
        self.free=set(free)
        self.proofs=tuple(tuple(p) for p in proofs)
        self.paths=[]
        unique={}
        for proof in self.proofs:
            chain=[]
            todo=[(term,()) for term in proof]
            while todo:
                term,ancestors=todo.pop()
                if term in self.free or term not in children:
                    continue
                if term not in unique:
                    unique[term]=len(unique)
                path=(*ancestors,unique[term])
                chain.append(path)
                todo.extend((child,path) for child in children[term])
            self.paths.append(chain)
        self.terms=tuple(unique)
        self.bitpaths=[tuple(sum(1<<x for x in path) for path in q) for q in self.paths]

    def costs(self,mask):
        return [sum(not (mask&p) for p in query) for query in self.bitpaths]

    def brute(self,budget):
        for k in range(len(self.terms)+1):
            for v in combinations(range(len(self.terms)),k):
                mask=sum(1<<i for i in v)
                if all(t<=budget for t in self.costs(mask)):
                    return k,mask
        raise AssertionError("storing all sibling terms should suffice")

    def optimize(self,budget,*,integer=True):
        """Provide an exact dual-price bound and a verified actual cache; MIP only suggests an upper bound."""
        import numpy as np
        from scipy.optimize import Bounds,LinearConstraint,linprog,milp
        from scipy.sparse import coo_matrix
        require(type(budget) is int and budget>=0,"negative proof budget")
        n=len(self.terms)
        active=[q for q in self.paths if len(q)>budget]
        if not active:
            return dict(lower=0,upper=0,max_prover_hashes=max(self.costs(0),default=0),mask=0)
        rows,cols,values,rhs=[],[],[],[]
        xterms=[]
        for q in active:
            local=[]
            for ancestors in q:
                y=n+len(xterms)
                xterms.append(ancestors)
                for col in (*ancestors,y):
                    rows.append(len(rhs))
                    cols.append(col)
                    values.append(-1)
                rhs.append(-1)
                local.append(y)
            for col in local:
                rows.append(len(rhs))
                cols.append(col)
                values.append(1)
            rhs.append(budget)
        cost=np.r_[np.ones(n),np.zeros(len(xterms))]
        mat=coo_matrix((values,(rows,cols)),shape=(len(rhs),len(cost))).tocsr()
        result=linprog(cost,A_ub=mat,b_ub=rhs,bounds=(0,1),method="highs")
        require(result.success,"no proposed native archive prices")
        unit=1<<20
        prices=[max(0,int(-v*unit)) for v in result.ineqlin.marginals]
        reduced=[unit]*n+[0]*len(xterms)
        for row,col,val in zip(rows,cols,values,strict=True):
            reduced[col]+=prices[row]*val
        lower=-sum(p*b for p,b in zip(prices,rhs,strict=True))+sum(min(0,v) for v in reduced)
        candidate=result.x
        if integer and any(1e-7<v<1-1e-7 for v in candidate[:n]):
            flags=np.zeros(len(cost))
            flags[:n]=1
            sol=milp(cost,integrality=flags,bounds=Bounds(0,1),constraints=LinearConstraint(mat,-np.inf,rhs),
                     options={"time_limit":15.0})
            if sol.x is not None:
                candidate=sol.x
        # From the LP or a partially integral solve, repair by maximizing capped remaining query gains.
        mask=sum(1<<i for i,x in enumerate(candidate[:n]) if x>=1-1e-7)
        while True:
            scores=[0]*n
            for q in self.bitpaths:
                uncovered=[p for p in q if not p&mask]
                deficit=len(uncovered)-budget
                if deficit>0:
                    for i in range(n):
                        bit=1<<i
                        if not mask&bit:
                            scores[i]+=min(deficit,sum(bool(bit&p) for p in uncovered))
            if not any(scores):
                break
            mask|=1<<max(range(n),key=scores.__getitem__)
        maximum=max(self.costs(mask))
        require(maximum<=budget and lower<=unit*mask.bit_count(),"native archive certificate failed")
        return dict(lower=-(-lower//unit),upper=mask.bit_count(),max_prover_hashes=maximum,mask=mask)
