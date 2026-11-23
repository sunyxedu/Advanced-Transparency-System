"""Check mixed cache faults, erasure-only information cuts, and an executable peeling decoder."""

from itertools import combinations
from random import Random

from fingerprint_laminar_repair import FingerprintRepair
from laminar_window_repair import Demand


def recover_clique(codec, rows, packet):
    unknown = set(codec.payload.plan.clique())
    known = {i:v for i,v in enumerate(rows) if i not in unknown}
    calls = 0
    while unknown:
        for d in codec.demands:
            missing = sorted(i for i in unknown if d.lo <= i < d.hi)
            if 0 < len(missing) <= d.erasures + d.errors:
                break
        else:
            raise AssertionError('claimed payload converse is not peelable')
        holes = set(missing[:d.erasures])
        cache = [None if i in holes else known.get(i, b'fixed provisional value') for i in range(d.lo,d.hi)]
        got, _ = codec.recover(packet, d, cache)
        for i in missing:
            known[i] = got[i-d.lo]
        unknown.difference_update(missing)
        calls += 1
    assert [known[i] for i in range(len(rows))] == rows
    return calls


def main():
    rng = Random(1729)
    cases = [(8,[Demand(0,8,0,1),Demand(0,4,1),Demand(4,8,1)]),
             (7,[Demand(0,7,1,1),Demand(1,4,0,1),Demand(4,7,2)]),
             (6,[Demand(0,6,1),Demand(1,5,2),Demand(2,4,0,1),Demand(2,4,2)]),
             (4,[Demand(0,4,0,2),Demand(0,2,1),Demand(3,3,2,1)]),
             (5,[Demand(0,3,0),Demand(3,5,1)])]
    checks = calls = 0
    for n, ds in cases:
        rows = [rng.randbytes(rng.choice([0,1,2,7,8,20,53])) for _ in range(n)]
        codec = FingerprintRepair(n,ds)
        if n==8:
            assert (codec.tags.plan.total,codec.payload.plan.total)==(2,2)
        packet = codec.publish(rows)
        calls += recover_clique(codec,rows,packet)
        for d in ds:
            local = rows[d.lo:d.hi]
            for h in range(min(d.erasures,len(local))+1):
                for holes in combinations(range(len(local)),h):
                    available = sorted(set(range(len(local)))-set(holes))
                    for s in range(min(d.errors,len(available))+1):
                        for stale in combinations(available,s):
                            guess = local.copy()
                            for i in holes: guess[i]=None
                            for i in stale: guess[i]=b'different'+(b'G'*90)
                            got,bad = codec.recover(packet,d,guess)
                            assert got==local and bad==set(holes)|set(stale)
                            checks+=1
    print(dict(families=len(cases),fault_patterns=checks,peeling_calls=calls))


if __name__=='__main__':
    main()
