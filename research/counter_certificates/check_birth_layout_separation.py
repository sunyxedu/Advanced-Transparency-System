"""Check a growing log with a large cold initial release and successive hot births, against all static-optimal ties."""

from functools import cache
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path

from check_subset_convolution_layout import score
from subset_convolution_layout import balanced, optimize
from traffic_aware_archive import Hot, Store


@cache
def perfect(keys):
    if len(keys) == 1:
        return (keys[0],)
    half = len(keys)//2
    result = []
    for more in combinations(keys[1:], half-1):
        left = (keys[0],*more)
        right = tuple(v for v in keys if v not in left)
        result.extend((a,b) for a in perfect(left) for b in perfect(right))
    return tuple(result)


def replace(shape, key, value):
    if type(shape) is int:
        return value if shape == key else shape
    return replace(shape[0],key,value),replace(shape[1],key,value)


def check(q):
    cold = 1 << q
    repeats = cold
    # Class-level trace, with one new cold batch and equal numbers of updates per hot key.
    keys = tuple(range(q))
    active = {-1:1, **{i:1 << (i+1) for i in keys}}
    births = {k:v.bit_length()-1 for k,v in active.items()}
    weights = [1,*([repeats]*q)]
    n = sum(weights)
    ideal = q * (q.bit_length()-1) + 1
    layouts = [(replace(tree, i, (i,-1)), i) for tree in perfect(keys) for i in keys]
    counts = [(score(shape,active,weights,births)[0],i,shape) for shape, i in layouts]
    cost, _, static = min(counts, key=lambda row:row[0])
    # Every optimum all-present class tree must be a perfect hot tree with one tip expanded.
    assert all(score(shape,active,weights,None)[0] == ideal * repeats + q.bit_length() for shape, _ in layouts)
    assert cost >= repeats * q * (q.bit_length()-1)//2
    if q <= 4:
        lex = optimize(active,weights,births=births,all_live_first=True)
        assert lex.joins == cost and score(lex.shape,active,weights,None) == score(static,active,weights,None)
    chronological = -1
    for key in keys:
        chronological = chronological,key
    assert score(chronological,active,weights,births)[0] == repeats*q
    # Materialize exactly the full live native trees and authenticate every fresh raw head.
    cold_keys = tuple(range(q,q+cold))
    initial_shape = balanced(cold_keys)
    def publish(layout):
        full = replace(layout,-1,initial_shape)
        store = Store()
        tree = Hot(full,store)
        tree.put((k,sha256(k.to_bytes(8,"big")).digest()) for k in cold_keys)
        for key in keys:
            for j in range(repeats):
                tree.put([(key,sha256(b"fresh" + key.to_bytes(8,"big") + j.to_bytes(8,"big")).digest())])
        assert store.join_requests == cold-1 + score(layout,active,weights,births)[0]
        return dict(joins=store.join_requests, distinct_joins=len(store.branches), leaf_hashes=len(store.leaves))
    return dict(hot_keys=q, cold_keys=cold, repeats=repeats, releases=n, full_leaf_changes=cold+repeats*q,
                checked_static_minimizers=len(layouts), static_best=publish(static), chronological=publish(chronological))


if __name__ == "__main__":
    result = [check(q) for q in (2,4,8)]
    folder = Path("tmp/cube-merkle-layout-2026-11-23")
    folder.mkdir(exist_ok=True,parents=True)
    (folder/"birth-family.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))
