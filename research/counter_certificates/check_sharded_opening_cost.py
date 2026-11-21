"""Compare all small assignments/layouts and count singleton changes of the actual linear auxiliaries."""

from hashlib import sha256
from itertools import combinations
import json
from random import Random

from sharded_opening_cost import occupancies,optimum


def layouts(v):
    for s in range(v+1):
        def parts(remaining):
            if not remaining: yield ()
            for d in range(1,remaining+1):
                for rest in parts(remaining-d): yield (d,*rest)
        for ds in parts(v-s):
            depths = tuple(range(s))+tuple(s+sum(ds[:j]) for j in range(len(ds)+1))
            yield s,ds,depths,s+sum(1 << d for d in ds)


def aux_rows(v,s,ds,values,weights):
    # Group elements are represented by their exponents for this finite equality check.
    levels = [None]*(s+len(ds)+1)
    levels[-1] = list(values)
    for j in reversed(range(len(ds))):
        width = 1 << ds[j]
        children = levels[s+j+1]
        levels[s+j] = [sum(x*y for x,y in zip(children[i:i+width],weights[j],strict=True))%65537
                       for i in range(0,len(children),width)]
    for j in reversed(range(s)):
        children = levels[j+1]
        enc = [v.to_bytes(4,"big") if type(v) is int else v for v in children]
        levels[j] = [sha256(b"tree"+l+r).digest() for l,r in zip(enc[::2],enc[1::2],strict=True)]
    return levels


def main():
    batches = candidates = changes = 0
    for v in range(5):
        n = 1 << v
        for b in range(1,min(4,n)+1):
            total,active,single = occupancies(v,b)
            num,observed,unique = 0,[0]*(v+1),[0]*(v+1)
            for selected in combinations(range(n),b):
                num += 1
                for p in range(v+1):
                    cells = [0]*(1 << p)
                    for i in selected: cells[i >> (v-p)] += 1
                    observed[p] += sum(x>0 for x in cells)
                    unique[p] += cells.count(1)
            assert (num,observed,unique) == (total,active,single)
            batches += num
            for budget in range(v,v+10):
                for costs in (active,single):
                    best = min((sum(costs[i] for i in depths),s,ds)
                               for s,ds,depths,price in layouts(v) if price <= budget)
                    assert optimum(costs,budget) == best
                    candidates += 1
    rng = Random(854)
    v = 7
    for s,ds,depths,_ in layouts(v):
        n = 1 << v
        vals = [rng.randrange(65537) for _ in range(n)]
        delta = rng.sample(range(n),11)
        after = vals.copy()
        for i in delta: after[i] = (after[i]+rng.randrange(1,65537))%65537
        mus = [[rng.randrange(1,65537) for _ in range(1 << d)] for d in ds]
        old = aux_rows(v,s,ds,vals,mus)
        new = aux_rows(v,s,ds,after,mus)
        for p,a,b in zip(depths,old,new,strict=True):
            hits = [0]*len(a)
            for i in delta: hits[i >> (v-p)] += 1
            assert all((count != 1 or x != y) and (count or x == y) for x,y,count in zip(a,b,hits,strict=True))
            changes += hits.count(1)
    v,b = 20,1024
    total,active,single = occupancies(v,b)
    samples = {}
    for budget in (v,2*v,4*v,8*v,16*v,64*v):
        samples[budget] = []
        for costs in (single,active):
            val,s,ds = optimum(costs,budget)
            samples[budget].append(dict(expected_per_epoch=round(val/total,4),shard_bits=s,local_widths=ds))
    print(json.dumps(dict(enumerated_batches=batches,offline_layout_checks=candidates,
                          verified_singleton_changes=changes,capacity=1 << v,updates=b,
                          singleton_and_affected_optima=samples),indent=2))


if __name__ == "__main__":
    main()
