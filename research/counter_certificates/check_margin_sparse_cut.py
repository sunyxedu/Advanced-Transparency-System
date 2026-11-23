"""Recheck compressed anonymous margin cuts, with truly authenticated native frontier refinements."""

from collections import Counter
from random import Random
from check_margin_inference import fixture,proof_rows
from margin_native_frontier import wire_optimum
from margin_sparse_cut import check,hint_intervals,nonzero_runs


def main():
    rng=Random(723);checked=0
    for _ in range(180):
        n=rng.randrange(5,15)
        sets=[tuple(x for x in range(n) if rng.getrandbits(1)) for _ in range(rng.randint(2,5))]
        scope,actual=fixture(sets,n);trees=proof_rows(sets)
        if not actual:continue
        key=rng.choice(tuple(actual));p=rng.choice([j for j in range(n) if j not in sets[key]])
        proof=wire_optimum(scope,trees,key,p,p+1)
        J=hint_intervals(n,p,p+1,proof.hint);runs=nonzero_runs(scope.cols)
        types=sorted((*t,k) for t,k in Counter(scope.unknown.values()).items())
        named={i:scope.meta[i] for i in {key,*proof.packets}}
        roots={i:trees[i].root.ref for i in proof.packets}
        assert check(n,runs,types,named,roots,proof.packets,[key],p,p+1,J)
        if proof.packets:
            k,w=next(iter(proof.packets.items()));bad=dict(proof.packets);bad[k]=w[:-1]
            try:check(n,runs,types,named,roots,bad,[key],p,p+1,J)
            except ValueError:pass
            else:raise AssertionError('corrupt native refinement passed')
        checked+=1
    # Residual geometry with no length-n fanout array: every available occurrence falls after this window.
    n=1<<50;q=17;f=3;l=n-3
    assert check(n,[(n-100,n-100+q,1)],[(f+1,l,q,1)],{'target':(f,l,q+2)},{},{},
                 ['target'],10,n//2,hint_intervals(n,10,n//2,b''))
    print(checked,'native sparse certificates and a 2^50-position compressed Hall window')


if __name__=='__main__':main()
