"""Compare native moment cuts with independent label enumeration and canonical direct interval proofs."""

import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

from check_margin_inference import fixture
from margin_components import components
from margin_native_moment import Planner, Weights, direct, frontier, label_cost, native_moment, pack_moment, reported, verify
from margin_moment_wire import Fanout, MODES, best_exact, encode_exact, path_count, read_exact
import nested_postings as native


OUT = Path("tmp/native-moment-cut-2026-11-23")


def make(data, n, base=0, hashes=None):
    if hashes is None:
        hashes = [sha256((base + p).to_bytes(8, "big")).digest() for p in range(n)]
    roots = {}
    for k, row in enumerate(data):
        if row:
            group = native.Group()
            for p in row:
                group.append(native.Node.single(base + p, hashes[p]))
            roots[k] = group.root()
    return Planner(base, n, roots)


def enumerate_prices(planner, key, goal, prices, complement, label_mode=None):
    n = planner.n
    terms = []
    for bits in product((0, 1), repeat=n):
        terms.append(sum(map(len, pack_moment(planner.roots, planner.base, bits).values())))
    best = None
    for b0 in product((0, 1), repeat=n):
        if not all(b0[p] for p in goal):
            continue
        feasible = True
        for k, actual in planner.actual.items():
            r = planner.refs[k]
            a, b = r.first + 1 - planner.base, r.last - planner.base
            positive = any(b0[p] for p in actual)
            false = any(not b0[p] and p not in actual for p in range(a, b))
            if positive and (false or k == key):
                feasible = False
                break
        if not feasible:
            continue
        selected = [i for i, bit in enumerate(b0) if bit != complement]
        for buys in product((0, 1), repeat=len(selected)):
            paid = [i for i, f in zip(selected, buys) if f]
            if any(prices[i] is None for i in paid):
                continue
            mask = sum(1 << (n - 1 - p) for p in selected if p not in paid)
            width = max(1, ((n - 1).bit_length() + 7) // 8)
            cost = terms[mask] + sum(prices[i] for i in paid) + label_cost(b0, label_mode, width)
            if best is None or cost < best:
                best = cost
    return best


def all_strong(planner, scope, actual, rng):
    """Build the literal incidence reachability and random strictly monotone SCC numberings independently."""
    keys = list(actual)
    off = len(keys)
    n = planner.n + off
    adj = [{i} for i in range(n)]
    for r, k in enumerate(keys):
        a, b, _ = scope.unknown[k]
        for p in range(a, b):
            x, y = (off + p, r) if p in actual[k] else (r, off + p)
            adj[x].add(y)
    for i in range(n):
        for v in adj:
            if i in v:
                v.update(adj[i])
    c = [min(j for j in reach if i in adj[j]) for i, reach in enumerate(adj)]
    want = {r for root in planner.roots.values() for r in ambiguous(root)
            if len({c[off + p] for p in range(r.first + 1 - planner.base, r.last - planner.base)}) > 1}
    for _ in range(3):
        # Every comparable SCC receives at least one positive predecessor weight. Incomparable ones may coincide.
        weight = {v: rng.randrange(1, 4) for v in c}
        labels = [sum(weight[u] for u in set(c) if i in adj[u]) for i in range(off, n)]
        w = Weights(planner.base, labels)
        got = {r for root in planner.roots.values() for r in ambiguous(root) if w.score(r) is None}
        assert got == want
    _, longest, _ = components(scope, actual)
    w = Weights(planner.base, longest)
    assert {r for root in planner.roots.values() for r in ambiguous(root) if w.score(r) is None} == want
    return len(want)


def ambiguous(root):
    r = root.ref
    if 2 < r.count < r.last - r.first + 1:
        yield r
        for child in root.children:
            yield from ambiguous(child)


def verify_goal(planner, degrees, k, goal, result):
    purchased = {p: degrees[p] for p in result.purchased}
    moment = verify(planner.refs, planner.base, k, goal, result.side, purchased, result.complement, result.packets)
    assert moment == sum(v * z for v, z in zip(degrees, result.side, strict=True))


def finite():
    rng = Random(10283)
    cases = tested = useful = equal = dominated = impossible = 0
    hybrid_example = None
    for trial in range(260):
        n = rng.randrange(4, 9)
        data = [tuple(i for i in range(n) if rng.getrandbits(1)) for _ in range(rng.randrange(1, 5))]
        base = trial % 3 * 100
        planner = make(data, n, base)
        scope, actual = fixture(data, n)
        all_strong(planner, scope, actual, rng)
        degrees = [sum(p in row for row in data) for p in range(n)]
        weights = [rng.randrange(-5, 6) for _ in range(n)]
        packs = pack_moment(planner.roots, base, weights)
        assert native_moment(planner.refs, base, weights, packs) == sum(v * z for v, z in zip(degrees, weights))
        if packs:
            try:
                native_moment(planner.refs, base, weights, {})
            except ValueError:
                pass
            else:
                raise AssertionError("unchecked hidden moment")
        cases += 1
        if not actual:
            continue
        key = rng.choice(list(actual))
        a, b, _ = scope.unknown[key]
        missing = [p for p in range(a, b) if p not in actual[key]]
        goals = set(p for p in missing if rng.getrandbits(1)) or set(missing)
        direct_wire = direct(planner.roots[key], [p + base for p in goals])
        direct_front = frontier(planner.refs[key], direct_wire)
        assert all(reported(direct_front, base + p) is False for p in goals)
        prices = [rng.choice([2, 19, 90, 150, None]) for _ in range(n)]
        for comp in (False, True):
            for tariff in ([None] * n, prices):
                cut = planner.solve(key, goals, tariff, complement=comp)
                if n <= 7:
                    expected = enumerate_prices(planner, key, goals, tariff, comp)
                    assert (cut.cost if cut else None) == expected
                    tested += 1
                if cut is None:
                    impossible += 1
                    continue
                verify_goal(planner, degrees, key, goals, cut)
                if not cut.purchased:
                    assert cut.cost >= len(direct_wire)
                    proof = frontier(planner.refs[key], cut.packets.get(planner.refs[key], b""))
                    assert all(reported(proof, base + p) is False for p in goals)
                    equal += cut.cost == len(direct_wire)
                    dominated += cut.cost > len(direct_wire)
                elif cut.cost < len(direct_wire):
                    useful += 1
                    if cut.packets and hybrid_example is None:
                        hybrid_example = dict(data=data, key=key, targets=sorted(goals), prices=prices,
                                              native=sum(map(len, cut.packets.values())), purchased=cut.purchased,
                                              cost=cut.cost, direct=len(direct_wire))
    return dict(classes=cases, exhaustive_optima=tested, native_direct_equal=equal, native_direct_strict=dominated,
                impossible=impossible, independent_coupon_beats_direct=useful, mixed_example=hybrid_example)


def replicated(copies):
    # Different original group roots, all forced to expand under a strongest/targeted unaided moment.
    data = [(0, 1, j + 3) for j in range(copies)] + [(2,)]
    n = copies + 3
    p = make(data, n)
    d = [sum(i in row for row in data) for i in range(n)]
    bare = p.solve(0, [2])
    licensed = p.solve(0, [2], [7 if i == 2 else None for i in range(n)])
    verify_goal(p, d, 0, [2], bare)
    verify_goal(p, d, 0, [2], licensed)
    direct_wire = direct(p.roots[0], [2])
    assert bare.cost == 99 * copies and len(direct_wire) == 99 and licensed.cost == 7
    return dict(copies=copies, bare=bare.cost, direct=len(direct_wire), registered=licensed.cost)


def mixed_certificate():
    data = [(0, 2, 4, 6, 12, 14, 16, 18), (1,), (8,)]
    n = 19
    planner = make(data, n)
    degree = [sum(i in row for row in data) for i in range(n)]
    goals = [1, 8]
    tariff = [7 if i == 1 else 500 if i == 8 else None for i in range(n)]
    def mode(prices, no_native):
        options = [planner.solve(0, goals, prices, complement=c, no_native=no_native) for c in (False, True)]
        valid = [x for x in options if x is not None]
        chosen = min(valid, key=lambda c: c.cost)
        verify_goal(planner, degree, 0, goals, chosen)
        return chosen
    combined = mode(tariff, False)
    direct_cost = len(direct(planner.roots[0], goals))
    alone = mode([None] * n, False).cost
    points = mode(tariff, True).cost
    assert combined.purchased == (1,) and combined.packets and combined.cost < min(direct_cost, alone, points)
    # Also price a very strong separable control: license the first named hole and open the second natively.
    split_price = tariff[1] + len(direct(planner.roots[0], [8]))
    return dict(positions=goals, mixed=combined.cost, direct=direct_cost, moment_only=alone,
                points_only=points, ordinary_split=split_price)


def physical():
    rng = Random(81129)
    checked = modes = 0
    for _ in range(64):
        n = rng.randrange(5, 8)
        data = [(0, *tuple(p for p in range(1, n - 1) if rng.getrandbits(1)), n - 1)
                for _ in range(rng.randrange(1, 4))]
        p = make(data, n)
        if not p.actual:
            continue
        k = next(iter(p.actual))
        goal = [next(j for j in range(1, n - 1) if j not in data[k])]
        fan = Fanout(0, [sum(j in v for v in data) for j in range(n)])
        prices = [8 + 32 * path_count(n, j) for j in range(n)]
        complete = []
        for rev in (False, True):
            for mode in MODES:
                cut = p.solve(k, goal, prices, complement=rev, label_mode=mode)
                exact = enumerate_prices(p, k, set(goal), prices, rev, mode)
                assert exact == (None if cut is None else cut.cost + cut.label_work)
                checked += 1
                if cut is not None:
                    wire = encode_exact(cut, mode, fan)
                    assert len(wire) == 13 + exact
                    moment = read_exact(p.refs, 0, n, k, goal, wire, independent_root=fan.cut.root)
                    assert moment == sum(c * b for c, b in zip(fan.counts, cut.side))
                    complete.append(len(wire))
                    modes += 1
        for rev in (False, True):
            fixed = p.solve(k, goal, prices, complement=rev, fixed_side=tuple(int(i in goal) for i in range(n)))
            if fixed is not None:
                candidate = encode_exact(fixed, "named", fan, goals=goal)
                assert read_exact(p.refs, 0, n, k, goal, candidate, independent_root=fan.cut.root) == sum(fan.counts[j] for j in goal)
                complete.append(len(candidate))
        best = best_exact(p, k, goal, prices, fan)
        assert (len(best[0]) if best else None) == min(complete, default=None)
    return dict(exact_label_prices=checked, complete_wires=modes)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=OUT / "finite.json")
    args = ap.parse_args()
    result = dict(finite=finite(), separation=[replicated(j) for j in (1, 4, 16, 64)], mixed=mixed_certificate(),
                  physical=physical())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
