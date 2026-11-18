"""Exhaust weighted slack placements and prepare an independently trained table for the Go benchmark."""

import argparse
from collections import Counter
from itertools import combinations
import json
from pathlib import Path
from random import Random
from time import perf_counter

from check_rfc_consistency_cache import Shape, actual_demands
from rfc_catalog_query import consistency_path
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_consistency_cache import SuffixCache
from rfc_consistency_cache import PublishedCuts, all_depths, calendar_depths, weighted_depths


def expected(anchors, last, weights):
    return sum(w*(next(t for t in (*anchors,last) if t>=j)-j) for j,w in weights.items())


def exact():
    rng = Random(893)
    checked = 0
    for s in range(4,13):
        for trial in range(64):
            demands = {j:1 if j==1 else j+1 for j in range(1,s-1)}
            if trial%2:
                demands = {j:q+rng.randrange(4) for j,q in demands.items() if rng.randrange(4)}
            weights = {j:rng.randrange(20) for j in demands}
            a, b = rng.randrange(3), rng.randrange(3)
            base = calendar_depths(s,demands.items(),a,b)
            selected = weighted_depths(s,demands.items(),weights,a,b)
            assert len(base)==len(selected) and base[:1]==selected[:1]
            opt = None
            for anchors in combinations(range(1,s-1), len(base)):
                if anchors[:1]!=base[:1]:
                    continue
                last = s-1
                if all(next(t for t in (*anchors,last) if t>=j)-j <= a*q+b for j,q in demands.items()):
                    objective = expected(anchors,last,weights)
                    opt = objective if opt is None else min(opt,objective)
            assert expected(selected,s-1,weights) == opt
            checked += 1
    # Equal rate and maximum gap, different exact historical cache needs.
    even, odd = PublishedCuts(), PublishedCuts()
    for i in range(1,2049):
        for size,cal in ((2*i,even),(2*i-1,odd)):
            s = size.bit_count()
            depths = calendar_depths(s,cal.demands(size),1,0)
            assert depths == (all_depths(i.bit_count(),1,0) if size%2==0 else ())
            cal.add(size)
    for k in range(2,18):
        assert len(consistency_path(Shape((1<<k)+1),(1<<k)-1))==k+2
        assert len(consistency_path(Shape((1<<k)+2),(1<<k)))==1
    return checked


def archive_check():
    tree = Directory(TreeHash,True)
    weights = {s:{j:(3*j+1)%7 for j in range(1,s-1)} for s in range(1,15)}
    base, tuned = SuffixCache(1), SuffixCache(1,weights=weights)
    checks = 0
    for n in range(1,3073):
        tree.append_leaf(TreeHash.leaf(n.to_bytes(4,'big')))
        peaks = [node for node in reversed(tree.peaks) if node is not None]
        for cache in (base,tuned):
            cache.publish(n,peaks)
        assert base.hashes==tuned.hashes and base.stored==tuned.stored
        if n.bit_count()>=6:
            original = tree.at(n)
            cut = tuned.cut(n,original.subroot)
            for m in (1,n//2,n-2):
                proof = cut.consistency(m)
                assert proof==consistency_path(original,m) and cut.fresh<=len(proof)
                checks += 1
    return checks


def train(height, per_workload):
    nmax = 1 << height
    weights = [Counter() for _ in range(height+1)]
    for mode in range(4):
        rng = Random(18119+mode)
        for _ in range(per_workload):
            n = rng.randint(2,nmax)
            if mode==0:
                m = rng.randint(1,n-1)
            elif mode==1:
                m = n-rng.randint(1,min(256,n-1))
            elif mode==2:
                m = nmax//2
                n = rng.randint(m+1,nmax)
            else:
                while n.bit_count()<2:
                    n = rng.randint(2,nmax)
                j = rng.randint(1,n.bit_count()-1)
                rem = n
                for _ in range(j):
                    rem -= 1 << (rem.bit_length()-1)
                m = n-rem
            for depth in actual_demands(n,[m]):
                weights[n.bit_count()][depth] += 1
    depths, before, after = [],0,0
    for s,row in enumerate(weights):
        minimum = {j:1 if j==1 else j+1 for j in range(1,s-1)}
        plan = weighted_depths(s,minimum.items(),dict(row),1,0)
        depths.append(plan)
        before += expected(all_depths(s,1,0),s-1,row)
        after += expected(plan,s-1,row)
    assert after <= before
    return dict(Height=height, Plans=depths, TrainingQueries=4*per_workload, TrainingGreedyJoins=before,
                TrainingWeightedJoins=after)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--height',type=int,default=18)
    parser.add_argument('--training-per-workload',type=int,default=4000)
    parser.add_argument('--save-plan',type=Path)
    args = parser.parse_args()
    checks = exact()
    readings = archive_check()
    started = perf_counter()
    result = train(args.height,args.training_per_workload)
    result['TrainingSeconds'] = perf_counter()-started
    if args.save_plan:
        args.save_plan.write_text(json.dumps(result))
    print(json.dumps(dict(exact_weighted_instances=checks, calendar_prefixes=4096, archive_proofs=readings, **result)))
