"""Open all query shapes on small changing original roots, including sparse fallbacks and buried erasures."""

from hashlib import sha256
from itertools import combinations
from random import Random

from client_aided_merkle_history import Policy,Publisher,verify
from vindex_external_audit import mpt_join


def check():
    rng=Random(17261)
    cases=projected=buried=outside=rejected=0
    for height in range(4):
        D=1<<height
        join=lambda j,i,l,r:mpt_join(8*(height-j)+7,l,r)
        initial=[sha256(rng.randbytes(32)).digest() for _ in range(D)]
        sources=[initial]
        for missing in sorted({0,min(3,D-1),D-1}):
            policy=Policy(height,missing,2,mode='coded')
            literal=Policy(height,missing,2,mode='literal')
            est=Publisher(policy,initial,join)
            full=Publisher(literal,initial,join)
            pins=[full.root]
            sources=[initial]
            for _ in range(4):
                xs=sources[-1][:]
                changes={i:sha256(rng.randbytes(35)).digest() for i in rng.sample(range(D),min(2,D))}
                for i,v in changes.items():
                    xs[i]=v
                sources.append(xs)
                assert est.publish(changes)==full.publish(changes)
                pins.append(full.root)
            for epoch,raw in enumerate(sources):
                for k in range(1,D+1):
                    for subset in combinations(range(D),k):
                        leaves={i:raw[i] for i in subset}
                        plan=policy.calendar(subset)
                        wire,work=est.history.prove(epoch,plan,raw.__getitem__,join)
                        classic,exact=full.history.prove(epoch,literal.calendar(subset),raw.__getitem__,join)
                        ops,ordinary=verify(policy,pins[epoch],leaves,wire,join,collect=True)
                        baseline,_=verify(literal,pins[epoch],leaves,classic,join)
                        assert len(wire)==len(classic) and ordinary==classic and not exact
                        assert ops['native_joins']==baseline['native_joins'] and (D-k>missing or not work)
                        cases+=1
                        projected+=int(bool(ops['coded_siblings']))
                        buried+=sum(s.coded and len(s.hidden)<len(s.erased) for s in plan)
                        outside+=int(bool(work))
                        if ops['coded_siblings'] and (cases%29==0 or epoch==0 and k==3):
                            stage=next(i for i,s in enumerate(plan) if s.coded)
                            pos=32*sum(len(s.hidden) for s in plan[:stage])
                            changed=wire[:pos]+bytes([wire[pos]^1])+wire[pos+1:]
                            try:
                                verify(policy,pins[epoch],leaves,changed,join)
                            except ValueError:
                                rejected+=1
                            else:
                                raise AssertionError('altered coded side accepted under the same original root')
    assert projected and buried and outside and rejected
    return dict(original_answers=cases,coded=projected,strict_target_subsets=buried,sparse_fallbacks=outside,
                wrong_coded_sides_rejected=rejected)


if __name__=='__main__':
    print(check())
