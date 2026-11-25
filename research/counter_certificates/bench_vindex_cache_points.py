"""Measure cold point-proof work at equal optimal all-date storage, including native full-hash controls."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from statistics import median
from time import process_time

from bench_vindex_dated_storage import workload
from check_vindex_dated_storage import AREA as FULL, LARGE, OLD
from check_vindex_lifetime_cache import AREA, NAMES, quantiles, snapshot_bits
from lifetime_cache_frontier import minimum_cache, missing_counts
from lifetime_query_chains import balance, coextensive_chains, point_work
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_external_audit import verify_lookup
from vindex_lifetime_cache import Reader, native_lifetimes, write_cache


def run(case, repeats, core):
    os.sched_setaffinity(0, {core})
    folder = AREA / case
    name = NAMES[case]
    source = LARGE if case == "go" else OLD / name / "dated"
    plan = NativePlan(source)
    pins, rows, periods = native_lifetimes(plan)
    document = json.loads((folder/"frontier.json").read_bytes())
    require(plan.identity.hex() == document["root_calendar"], "inconsistent public historical calendar")
    cohorts = coextensive_chains(plan, rows, periods)
    active = missing_counts(periods, bytearray(len(rows)), plan.epochs)
    budgets = [n//4 for n in active]
    basic = minimum_cache(periods,budgets)
    loads = missing_counts(periods,basic,plan.epochs)
    anchors = document["profiles"]["quarter"]["snapshot_dates"]
    metrics = {}
    masks = {"direct":basic, "balanced":balance(cohorts,rows,basic), "pooled":balance(cohorts,rows,basic,pool=True),
             "snapshots":snapshot_bits(periods,anchors), "full":bytearray([1])*len(rows)}
    proof_digests = set()
    queries = workload(name)
    for method,mask in masks.items():
        if method in ("balanced","pooled"):
            require(loads == missing_counts(periods,mask,plan.epochs), "tie resolution changed a certified date budget")
            write_cache(plan,folder/("quarter-"+method),pins,rows,mask)
        chosen = pins | {i for i,k in zip(rows,mask,strict=True) if k}
        stats = point_work(plan,chosen)
        worst = max(row[0] for row in stats)
        sample_dates = sorted({1,plan.epochs,*range(1,plan.epochs+1,max(1,plan.epochs//12)),
                               max(range(1,plan.epochs+1),key=lambda t:stats[t][0])})
        db = (Archive(FULL/name,source,"rank",mapped=True) if method=="full"
              else Reader(folder,source,"quarter-"+method,mapped=True))
        try:
            for t in sample_dates:
                maximum,_,_,end = stats[t]
                if end is not None:
                    key,_ = db._leaf(end)
                    db.reset()
                    value,wire,_ = db.lookup(t,key)
                    verify_lookup(plan.roots[t],key,value,wire)
                    require(db.hash_calls==maximum,"real maximizing point missed its claimed bound")
            ops,blocks,reads = [],[],[]
            digest = sha256()
            for t,key in queries:
                db.reset()
                value,wire,_ = db.lookup(t,key)
                require(db.hash_calls<=stats[t][0],"unexpected single-point hashing")
                ops.append(db.hash_calls)
                blocks.append(getattr(db,"sha_blocks",0))
                reads.append(db.reads()[1])
                digest.update((len(wire)).to_bytes(8,"big")+wire)
            proof_digests.add(digest.hexdigest())
        finally:
            db.close()
        metrics[method] = dict(words=sum(mask), worst_any_old_point=worst, checked_max_dates=sample_dates,
                               uniform_date_name_mean=sum(r[1] for r in stats)/sum(r[2] for r in stats),
                               sampled_hashes=quantiles(ops), sampled_sha_blocks=quantiles(blocks),
                               sampled_read_bytes=quantiles(reads), cpu_trials=[])
    require(len(proof_digests)==1,"cache selection changed historical proof bytes")
    methods = list(metrics)
    for rep in range(repeats):
        offset = (2*rep)%len(methods)
        for method in methods[offset:] + methods[:offset]:
            db = (Archive(FULL/name,source,"rank",mapped=True,meter=False) if method=="full"
                  else Reader(folder,source,"quarter-"+method,mapped=True,meter=False))
            digest = sha256()
            try:
                start = process_time()
                for t,key in queries:
                    db.reset()
                    _,wire,_ = db.lookup(t,key)
                    digest.update((len(wire)).to_bytes(8,"big")+wire)
                elapsed = process_time()-start
            finally:
                db.close()
            require(digest.hexdigest() in proof_digests,"timed reader changed output")
            metrics[method]["cpu_trials"].append(elapsed)
    for result in metrics.values():
        result["median_cpu"] = median(result["cpu_trials"])
    histogram = Counter(len(chain) for chains in cohorts.values() for chain in chains)
    result = dict(methods=metrics, cores=[core], queries=len(queries), proof_hash=proof_digests.pop(),
                  cohort_classes=len(cohorts), chain_lengths=histogram)
    (folder/"cold-points.json").write_text(json.dumps(result,indent=2)+"\n")
    print(case,[(k,v["worst_any_old_point"],round(v["median_cpu"],3)) for k,v in metrics.items()],flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=NAMES)
    cli.add_argument("--repeats",type=int,default=3)
    cli.add_argument("--core",type=int,default=min(os.sched_getaffinity(0)))
    args=cli.parse_args()
    run(args.case,args.repeats,args.core)
