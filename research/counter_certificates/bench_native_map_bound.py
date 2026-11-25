"""Certify all original Patricia placement competitors at one complete historical cache quota."""

import argparse
from fractions import Fraction
import gzip
import json
import os
from time import process_time

from bench_native_point_cache_gain import FULL, OUT
from check_matched_vindex_pages import save_report
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES
from native_any_cache_bound import bound
from native_cone_storage import cone_bound
from native_primary_forest_bound import relax, verify
from native_point_cache_gain import Jobs, native_graph
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import _Words, MAGIC


def run(case, core, mode, rounds, depth=0, percent=100, primary=0):
    os.sched_setaffinity(0, {core})
    area = OUT / FULL[case] / ("batched-exchange-" + mode)
    seed = json.loads((area / "result.json").read_bytes())
    plan = NativePlan(LARGE if case == "go" else OLD / NAMES[case] / "dated")
    edges, roots, weights, ids = native_graph(plan)
    jobs = Jobs(edges, roots, weights=weights, scale_points=True)
    scale = jobs.denominator * jobs.nroots
    original = _Words(area / "cache", (MAGIC,), mapped=True, meter=False)
    try:
        selected = {v for v, i in enumerate(ids) if original.get(i) is not None}
    finally:
        original.close()
    cost = jobs.cost(selected)
    require(cost == int(seed["cost"]) and len(selected) == seed["quota"], "wrong stored map words")
    start = process_time()
    mandatory = sorted((b * w for b, w in zip(jobs.base, jobs.weights, strict=True)), reverse=True)
    direct = sum(mandatory[len(selected):])
    if primary:
        need, work = jobs.factors(selected)
        proposed=Fraction(min(need[i]*work[i] for i in selected) * percent, 100 * scale)
        lower,cert=relax(jobs,selected,len(selected),proposed,depth=primary,rounds=rounds)
        elapsed=process_time()-start
        require(verify(jobs,selected,len(selected),cert,depth=primary)==lower and lower<=Fraction(cost,scale),
                "independent all-native original map certificate failed")
        base=f"primary-{primary}-{percent}"
        splits=cert.pop('tariffs');trace=cert.pop('progression')
        blob=gzip.compress(json.dumps(dict(case=case,mode=mode,depth=primary,quota=len(selected),
                    ids=sorted(selected),tariffs=splits,**cert),separators=(",",":")).encode(),mtime=0)
        (area/(base+".gz")).write_bytes(blob)
        save_report(area/(base+".json"),dict(case=case,mode=mode,depth=primary,percent=percent,lower=str(lower),
                    upper=str(Fraction(cost,scale)),lower_expected=float(lower),expected=cost/scale,
                    direct_expected=direct/scale,rounds=len(trace),witness_bytes=len(blob),
                    search_cpu=elapsed,verification_cpu=process_time()-start-elapsed,**cert))
        print(case,mode,primary,percent,float(lower),cost/scale,elapsed,flush=True)
        return
    if depth:
        need, work = jobs.factors(selected)
        hi = min((need[i] * work[i] for i in selected), default=0)
        quoted = Fraction(max(1, hi) * percent, 100)
        lower, proof = cone_bound(jobs, len(selected), quoted, depth=depth, rounds=rounds)
        require(lower <= cost, "the depth-limited certified bound exceeded an actual physical cache")
        save_report(area / f"cone-{depth}-{percent}.json", dict(case=case, mode=mode, budget=len(selected),
                    scale=str(scale), upper=str(cost), lower_native=str(max(direct, lower)),
                    direct_expected=direct/scale, cone_expected=float(lower/scale), expected=cost/scale,
                    quote=str(quoted), depth=depth, percent=percent, copies=proof['copies'],
                    sources=proof['sources'], rounds=proof['steps'], search_cpu=process_time()-start))
        print(case,mode,depth,percent,direct/scale,float(lower/scale),cost/scale,process_time()-start,flush=True)
        return
    lower, proof = bound(jobs, selected, len(selected), rounds=rounds)
    tangent=lower
    lower = max(Fraction(direct), lower)
    witness = dict(nodes=sorted(selected), grid=proof["grid"], coefficients=proof["coefficients"],
                   scale=str(scale), upper=str(cost), lower=str(lower), tangent=str(tangent), direct=str(direct), identity=plan.identity.hex())
    blob = gzip.compress(json.dumps(witness, separators=(",", ":")).encode(), mtime=0)
    (area / "bound.gz").write_bytes(blob)
    save_report(area / "bound.json", dict(case=case, mode=mode, eligible=len(ids), budget=len(selected),
                lower_native=str(lower), upper_native=str(cost), lower_expected=float(lower / scale),
                expected=cost / scale, direct_expected=direct / scale, tangent_expected=float(tangent / scale),
                grid=proof["grid"], bytes=len(blob), search_cpu=process_time() - start,
                rounds=len(proof["progression"])))
    print(case, mode, float(lower / scale), cost / scale, process_time() - start, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", type=int, required=True)
    p.add_argument("--mode", choices=("discount", "full"), default="discount")
    p.add_argument("--rounds", type=int, default=64)
    p.add_argument("--cone",type=int,default=0)
    p.add_argument("--percent",type=int,default=100)
    p.add_argument("--primary",type=int,default=0)
    a = p.parse_args()
    run(a.case, a.core, a.mode, a.rounds, a.cone,a.percent,a.primary)
