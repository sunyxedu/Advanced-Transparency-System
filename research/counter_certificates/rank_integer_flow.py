"""An optional checked integer max-flow backend preserving the native closure's maximal minimizing side."""

from rank_envelope_batch import Closure


class SparseClosure(Closure):
    def solve(self,extra,costs=None):
        extra=tuple(extra)
        prices=self.costs if costs is None else costs
        infinity=1+sum(abs(v) for v in prices)
        n=len(prices)
        # SciPy's compiled flow implementation accepts signed 32-bit capacities; retain arbitrary-precision fallback.
        if infinity>(1<<30)-1 or n>=(1<<31)-3:
            return super().solve(extra,costs)
        try:
            import numpy as np
            from scipy.sparse import csr_matrix
            from scipy.sparse.csgraph import breadth_first_order, maximum_flow
        except ImportError:
            return super().solve(extra,costs)
        s,t=n,n+1
        edges={}
        for i,value in enumerate(prices):
            if value<0: edges[s,i]=-value
            elif value: edges[i,t]=value
        for a,b in set(self.arcs).union(extra):
            if a!=b: edges[a,b]=infinity
        for v,state in set(self.fixed):
            key=(s,v) if state else (v,t)
            edges[key]=edges.get(key,0)+infinity
        rows=[a for a,b in edges]
        cols=[b for a,b in edges]
        cap=csr_matrix((np.asarray(list(edges.values()),dtype=np.int64),(rows,cols)),shape=(n+2,n+2))
        solved=maximum_flow(cap,s,t,method='dinic')
        flow=solved.flow.tocsr().astype(np.int64)
        residual=cap-flow
        residual.eliminate_zeros()
        imbalance=np.asarray(flow.sum(axis=1)).ravel()
        net=int(solved.flow_value)
        if ((flow+flow.transpose()).nnz or any(residual.data<0) or np.any(imbalance[:n]!=0)
                or int(imbalance[s])!=net or int(imbalance[t])!=-net):
            return super().solve(extra,costs)
        # Complement of all nodes reaching the sink is the unique maximal minimum source side.
        seen=set(map(int,breadth_first_order(residual.transpose().tocsr(),t,directed=True,return_predecessors=False)))
        chosen=[i not in seen for i in range(n)]
        price=sum(c for i,c in enumerate(prices) if chosen[i])
        feasible=all(not chosen[a] or chosen[b] for a,b in (*self.arcs,*extra)) and all(chosen[i]==v for i,v in self.fixed)
        if not feasible or net!=price-sum(min(0,v) for v in prices):
            return super().solve(extra,costs)
        return price,chosen
