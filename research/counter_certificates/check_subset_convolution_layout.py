"""Compare the exact convolution layout to independent cube-subgraph and binary topology enumerations."""

from functools import cache
from itertools import combinations
import json
from pathlib import Path
from random import Random
from time import process_time

from subset_convolution_layout import directed_arborescence, optimize


@cache
def trees(keys):
    if len(keys) == 1:
        return (keys[0],)
    all_keys = set(keys)
    out = []
    for n in range(len(keys)-1):
        for extras in combinations(keys[1:], n):
            left = (keys[0], *extras)
            right = tuple(sorted(all_keys-set(left)))
            out.extend((a, b) for a in trees(left) for b in trees(right))
    return tuple(out)


def score(shape, active, weights, births):
    joins = sides = 0
    for e, w in enumerate(weights):
        def visit(v):
            nonlocal joins, sides
            if type(v) is int:
                visible = births is None or births[v] <= e
                return visible, bool(active[v] >> e & 1)
            vl, al = visit(v[0])
            vr, ar = visit(v[1])
            if vl and vr and (al or ar):
                joins += w
                sides += int(al != ar) * w
            return vl or vr, al or ar
        if shape is not None:
            visit(shape)
    return joins, sides


def cube_oracle(m):
    # Independently enumerate every possible non-root vertex family, close upwards over supersets.
    vertices = 2**m - 1
    cost = [0] * (1 << vertices)
    for chosen in range(1, len(cost)):
        largest = chosen.bit_length()
        rest = chosen ^ (1 << (largest-1))
        ok_parent = any(largest ^ (1 << b) == 0 or rest >> ((largest ^ (1 << b))-1) & 1
                        for b in range(m) if largest >> b & 1)
        cost[chosen] = cost[rest]+1 if ok_parent else vertices+1
    for i in range(vertices):
        bit = 1 << i
        for mask in range(len(cost)):
            if not mask & bit:
                cost[mask] = min(cost[mask], cost[mask|bit])
    return cost


def finite():
    random = Random(974)
    cube_cases = 0
    for m in range(1, 5):
        costs = cube_oracle(m)
        if m <= 3:
            choices = range(len(costs))
        else:
            choices = {random.randrange(len(costs)) for _ in range(110)}
        for t in choices:
            terminals = [i for i in range(1, 2**m) if t >> (i-1) & 1]
            if t % 3 == 0:
                terminals.append(0)
            if terminals:
                terminals.append(terminals[-1])
            witness = directed_arborescence(terminals, m)
            assert len(witness) == costs[t]
            present = {0}
            for a, b in sorted(witness, key=lambda edge: edge[1].bit_count()):
                assert a in present and a & b == a and (a ^ b).bit_count() == 1 and b not in present
                present.add(b)
            assert set(terminals) <= present
            cube_cases += 1
    count = 0
    differing = None
    for n in range(1, 7):
        for i in range(30):
            m = random.randrange(1, 7)
            weights = [random.randrange(4) for _ in range(m)]
            active = {key: random.randrange(1 << m) for key in range(n)}
            first = {k: (v & -v).bit_length()-1 if v else m for k, v in active.items()}
            for births in (None, first, {k: -1 if random.getrandbits(1) else first[k] for k in active}):
                best = optimize(active, weights, births=births)
                expected = min(score(shape,active,weights,births) for shape in trees(tuple(active)))
                assert expected == (best.joins,best.siblings) == score(best.shape,active,weights,births)
                count += 1
            if differing is None:
                fixed = optimize(active,weights,births=first,all_live_first=True)
                pruned = optimize(active,weights,births=first)
                wrong, _ = score(fixed.shape,active,weights,first)
                if wrong > pruned.joins:
                    differing = dict(active=active,weights=weights,first=first,suboptimal=wrong,optimum=pruned.joins)
    assert differing
    return dict(cube_cases=cube_cases, binary_topology_cases=count, birth_sensitive_example=differing)


def original(case):
    from check_cochange_source import data
    from measure_cohort_original_layout import original_changes
    from traffic_aware_archive import Hot, Store, unpack

    source, manifests, certificate = data(case, 144 if case == "go" else 464)
    frames = [[(k,v) for k,_,v in rows] for _,_,rows in original_changes(manifests)]
    active, birth = {}, {}
    for i, rows in enumerate(frames):
        for key, _ in rows:
            active[key] = active.get(key, 0) | (1 << i)
            birth.setdefault(key, i)
    w = [1] * len(frames)
    t = process_time()
    result = optimize(active, w, births=birth)
    elapsed = process_time()-t
    ctrl = optimize(active, w)
    results = {}
    tied = optimize(active, w, births=birth, all_live_first=True)
    assert score(tied.shape, active, w, None)[0] == ctrl.joins
    for name, layout in (("birth_sensitive",result), ("all_preinstalled",ctrl), ("best_static_tie",tied)):
        store = Store()
        hot = Hot(layout.shape, store)
        roots = [hot.put(row) for row in frames]
        archive, stats = store.pack(roots)
        restored = unpack(archive)
        assert [restored[1][i] for i in restored[2]] == [store.hashes[i] for i in roots]
        measured, siblings = score(layout.shape, active, w, birth)
        assert measured == store.join_requests
        if name != "all_preinstalled":
            assert measured == layout.joins and layout.siblings == siblings
        results[name] = dict(fixed_tree_joins=score(layout.shape,active,w,None)[0],actual_joins=measured,actual_sides=siblings,
                             archive_bytes=len(archive), **stats)
    return dict(keys=len(active), releases=len(frames), signatures=result.classes,
                signed_size=source.sources["ordinary"][2], original_carry_bytes=certificate.stat().st_size,
                optimize_cpu=elapsed, variants=results)


def timing(*, extended=False):
    from statistics import median
    rng = Random(472)
    def splits(columns):
        r = len(columns)
        union = [0] * (1 << r)
        cost = [0] * len(union)
        parts = [0] * len(union)
        for s in range(1,len(union)):
            first = s & -s
            other = s ^ first
            union[s] = union[other] | columns[first.bit_length()-1]
            if not other:
                continue
            best, arg = cost[other] + cost[first], other
            sub = (other-1) & other
            while sub:
                v = cost[sub] + cost[s^sub]
                if v < best:
                    best, arg = v, sub
                sub = (sub-1) & other
            parts[s] = arg
            cost[s] = best + union[s].bit_count()
        def shape(s):
            return s.bit_length()-1 if not parts[s] else (shape(parts[s]),shape(s^parts[s]))
        return shape(len(union)-1), cost[-1]
    report = []
    for r in ((8,12,14,16,18) if extended else (8,12,14,16)):
        m = 9
        profile = dict(enumerate(rng.sample(range(1,1<<m),r)))
        perf = {"direct_splits":[], "convolution":[]}
        orders = (("convolution","direct_splits"),("direct_splits","convolution"))
        for labels in orders[:1 if r > 16 else 2]:
            for name in labels:
                begin = process_time()
                if name == "convolution":
                    answer = optimize(profile,[1]*m)
                    tree, cost = answer.shape, answer.joins
                else:
                    tree, cost = splits(profile)
                perf[name].append(process_time()-begin)
                assert cost == score(tree,profile,[1]*m,None)[0]
                if "optimal" in perf:
                    assert perf["optimal"] == cost
                perf["optimal"] = cost
        report.append(dict(classes=r,dimensions=m,optimum=perf["optimal"],runs_per_method=len(perf["direct_splits"]),
                           cpu={k:median(perf[k]) for k in ("direct_splits","convolution")}))
    return report


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--original", action="store_true")
    modes.add_argument("--timing", action="store_true")
    modes.add_argument("--timing-extended", action="store_true")
    args = p.parse_args()
    if args.original:
        name, report = "original", {case:original(case) for case in ("go","sabre")}
    elif args.timing or args.timing_extended:
        name = "timing-extended" if args.timing_extended else "timing"
        report = timing(extended=args.timing_extended)
    else:
        name, report = "finite", finite()
    dest = Path("tmp/cube-merkle-layout-2026-11-23")
    dest.mkdir(exist_ok=True, parents=True)
    (dest/(name+".json")).write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report))
