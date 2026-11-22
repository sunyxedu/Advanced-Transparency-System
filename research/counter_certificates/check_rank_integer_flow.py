"""Compare native cut value and deterministic tie selection to the existing arbitrary-precision implementation."""

from itertools import product
from random import Random

from rank_envelope_batch import Closure
from rank_integer_flow import SparseClosure


def check():
    rng=Random(987363)
    trials=0
    for n in range(0,23):
        for j in range(33):
            model=SparseClosure()
            witness=[bool(rng.getrandbits(1)) for _ in range(n)]
            for _ in range(n): model.node(rng.randrange(-6,7))
            arcs=[]
            for a in range(n):
                for b in range(n):
                    if (not witness[a] or witness[b]) and rng.randrange(15)==0:
                        arcs.append((a,b))
            model.arcs=arcs[::2]+arcs[::5]
            model.fixed=[(i,x) for i,x in enumerate(witness) if rng.randrange(9)==0]
            for extra in ([],arcs[1::2]):
                result=model.solve(extra)
                assert result==Closure.solve(model,extra)
                if n<=7 and j<9:
                    feasible=[(sum(c for c,x in zip(model.costs,v,strict=True) if x),v)
                              for v in product((False,True),repeat=n)
                              if all(v[i]==x for i,x in model.fixed) and all(not v[a] or v[b] for a,b in (*model.arcs,*extra))]
                    best=min(p for p,v in feasible)
                    largest=[any(v[i] for p,v in feasible if p==best) for i in range(n)]
                    assert result==(best,largest)
                trials+=1
    outside=SparseClosure();outside.node(1<<80);outside.node(-(1<<82));outside.arcs=[(1,0)]
    assert outside.solve([])==Closure.solve(outside,[])
    return trials


if __name__=='__main__':print(check())
