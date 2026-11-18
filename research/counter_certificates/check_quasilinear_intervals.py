"""Verify deadlines, dependencies, raw-state chaining and finite arity lower bounds."""

from fractions import Fraction
from hashlib import sha256
from math import log
from random import Random
import json

from quasilinear_intervals import Calendar, ceil_log, scales_for


def simulate(horizon, depth, alpha, beta, every_cut):
    calendar = Calendar(horizon, depth, alpha, beta)
    # Endpoints are opaque to the scheduler. Direct and composed intervals
    # must agree with an independently replayed state sequence.
    initial = sha256(b'interval-check/v1').digest()
    records = [i.to_bytes(8, 'big') for i in range(horizon)]
    states = [initial]
    for raw in records:
        states.append(sha256(states[-1]+raw).digest())
    partial, receipts = {}, {}
    rng = Random(horizon)
    cuts = set(range(1, horizon+1)) if every_cut else {1, horizon, *(rng.randrange(1, horizon+1) for _ in range(200))}
    assert calendar.cover(0) == ()
    max_pieces = max_load = 0
    read = 0
    ratio_sum = sum(s.width//p.width-1 for p, s in zip(calendar.scales, calendar.scales[1:]))
    for tick in range(1, horizon+1):
        load = 0
        for part in calendar.service(tick):
            interval = part.interval
            a, b, s = interval.start, interval.end, interval.scale
            key = (a, b)
            assert 0 <= a < b <= tick and tick <= s.ready(b)
            assert key not in receipts and partial.get(key, 0) == part.offset
            if s.child_width:
                for i in range(a, b, s.child_width):
                    assert (i, i+s.child_width) in receipts
            done = part.offset+part.units
            load += part.units
            if done < s.work:
                partial[key] = done
            else:
                assert done == s.work
                partial.pop(key, None)
                state = states[a]
                if s.child_width:
                    for i in range(a, b, s.child_width):
                        before, after = receipts[i, i+s.child_width]
                        assert before == state
                        state = after
                else:
                    for raw in records[a:b]:
                        state = sha256(state+raw).digest()
                assert state == states[b]
                receipts[key] = (states[a], state)
        assert load <= 1 + len(calendar.lanes)*calendar.quantum
        max_load = max(max_load, load)
        if tick in cuts:
            packet = calendar.cover(tick)
            assert len(packet) <= 1+(depth+1)*ratio_sum
            end, root = 0, initial
            for interval in packet:
                assert interval.start == end
                before, root_after = receipts[end, interval.end]
                assert before == root
                root, end = root_after, interval.end
            assert (end, root) == (tick, states[tick])
            max_pieces = max(max_pieces, len(packet))
            read += 1
    for s in calendar.scales:
        for b in range(s.width, horizon+1, s.width):
            if s.ready(b) <= horizon:
                assert (b-s.width, b) in receipts
    return read, max_pieces, max_load, len(receipts)


def partition_prices(one, n, k):
    prices = [0] + [float('inf')]*n
    for _ in range(k):
        prices = [float('inf')] + [min((prices[m-j]+one[j] for j in range(1, m+1)), default=float('inf'))
                                    for m in range(1, n+1)]
    return prices


def lower_checks(n, depth, alpha):
    charge = lambda f: f*(1+ceil_log(f))**alpha
    # The direct proof is always available at every greater depth. Enumerate
    # all ordered positive child lengths (through min-plus convolution).
    optimal = [0]+[charge(f) for f in range(1, n+1)]
    for level in range(1, depth+1):
        if level > 1:
            alternatives = [partition_prices(optimal, n, k) for k in range(2, n+1)]
            optimal = [min((optimal[m], *(charge(k)+row[m] for k, row in enumerate(alternatives, 2))))
                       for m in range(n+1)]
        for m in range(1, n+1):
            for k in range(1, min(5, m)+1):
                cost = min(partition_prices(optimal, m, j)[m] for j in range(1, k+1))
                # Independent Jensen relaxation over layer cardinalities;
                # inserting unary nodes costs at most (d-1)*m.
                relaxed = {m: 0.0}
                for _ in range(level):
                    relaxed = {a: min(prev + b*(1+log(b/a))**alpha for b, prev in relaxed.items() if b >= a)
                               for a in range(1, m+1)}
                assert m <= cost and min(relaxed[j] for j in range(1, k+1)) <= cost+(level-1)*m+1e-8
    return depth*sum(min(5, m) for m in range(1, n+1))


def check():
    totals = [0, 0, 0, 0]
    for n in (1, 2, 31, 64, 251, 710, 2048, 8193):
        for d in (1, 2, 3, 4):
            for a, b in ((1, 0), (1, 2), (2, 1)):
                r = simulate(n, d, a, b, n < 3000)
                totals = [totals[0]+r[0], max(totals[1], r[1]), max(totals[2], r[2]), totals[3]+r[3]]
    # Model enormous horizons symbolically without allocating a dispatch table.
    shape_checks = 0
    for h in (32, 128, 1024, 4096):
        for d in (2, 3, 4, 5):
            scales = scales_for(1 << h, d, 1, 1)
            assert scales[-1].width == 1 << h
            assert all(s.depth <= d and s.inputs >= max(1, s.width//max(1,s.child_width)) for s in scales)
            u = sum(Fraction(s.work, s.width) for s in scales)
            assert u > 0 and len(scales) <= h+1
            shape_checks += 1
    minima = sum(lower_checks(18, 4, a) for a in (1, 2, 3))
    return dict(cuts=totals[0], max_pieces=totals[1], max_abstract_units=totals[2],
                completed_receipts=totals[3], finite_forest_bounds=minima, large_horizon_shapes=shape_checks)


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))
