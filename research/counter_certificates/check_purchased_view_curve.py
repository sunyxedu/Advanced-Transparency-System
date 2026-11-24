"""Physically transmit the supported single-cover byte curve for the screened genuine all-key windows."""

import argparse
from hashlib import sha256
import json
import os
from time import perf_counter, process_time

from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_purchased_view_source import AREA, stress_questions
from check_shared_window_service import wanted
from multihead_repair_receiver import best_transport
from ordered_batch_reader import OrderedBatch
from packed_digit_runs import require
from purchased_view_curve import supported
from purchased_view_cut import solve
from purchased_view_source import SingleCover, cold, read


def check(case, n):
    data, _, signed = current(case, n)
    cert = data.receipts['ordinary'].read_bytes()
    qs = stress_questions(case, n, data)
    truth = tuple(wanted(data, qs))
    batch = OrderedBatch(data, qs)
    max_end = max(q[5] for q in qs)
    epoch = next(i for i, v in enumerate(data.views['ordinary']) if v.size >= max_end)
    single = SingleCover(batch, epoch)
    before = process_time()
    clock = perf_counter()
    curve, calls = supported(batch.raw, batch.pool, single.terms)
    planning = process_time() - before
    planning_wall = perf_counter() - clock
    points = []
    best = None
    best_packet = None
    for (r, v), (rw, nw) in curve.items():
        plan = solve(batch.raw, batch.pool, single.terms, raw_weight=rw, native_weight=nw)
        require((len(plan.raw), len(plan.native)) == (r, v), 'inconsistent parametric cut')
        proof = single.pack(plan.raw, plan.native)
        require(read(data.sources['ordinary'], data.trust, qs, proof) == truth, 'supported state changes original answer')
        wire, codec = best_transport([b'PRcold01', cert, signed, proof])
        point = dict(raw=r, native=v, weights=[rw, nw], acquired=len(plan.bought), packet=len(wire), codec=codec,
                     graph=[plan.vertices, plan.implications], residual=[plan.live_vertices, plan.live_arcs],
                     sha256=sha256(wire).hexdigest())
        points.append(point)
        if best is None or len(wire) < best['packet']:
            best, best_packet = point, wire
    result = cold(data.trust, data.images['ordinary'], data.host, data.notes, qs, best_packet)
    require(result == truth, 'stock origin failed on the selected supported-price packet')
    folder = AREA / (case + str(n))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / (best['sha256'] + '.cold')).write_bytes(best_packet)
    report = dict(case=case, n=n, genuine_epoch=epoch, questions=len(qs), answer=answer_hash(result).hex(),
                  flow_calls=calls, supported_vertices=len(points), planning_cpu=planning, planning_wall=planning_wall,
                  cpu_affinity=sorted(os.sched_getaffinity(0)), openblas_threads=os.environ.get('OPENBLAS_NUM_THREADS'),
                  points=points, best=best)
    (folder / 'supported.json').write_text(json.dumps(report, indent=2) + '\n')
    print(case, n, len(curve), calls, round(planning, 3), best, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=('go', 'sabre'))
    parser.add_argument('n', type=int)
    args = parser.parse_args()
    check(args.case, args.n)
