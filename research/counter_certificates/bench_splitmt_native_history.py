"""Retain SplitMT upper levels and optimally fill its boundary layer on the original RFC history."""

import argparse
from fractions import Fraction
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time

from bench_native_block_price import OUT as SOURCE, all_positions, problem
from bench_native_point_cache_gain import FULL
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from joint_native_history_exchange import read_raw
from native_consistency_cache import enumerate_consistency
from native_point_cache_gain import Jobs
from native_storage_evictions import reduce_bytes
from packed_digit_runs import require
from raw_native_fringe_store import Store, write
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


OUT = Path("tmp/splitmt-native-history-2026-11-29")


def fill_level(plan, jobs, paid, quota):
    levels = [[] for _ in range(plan.n.bit_length())]
    for u in range(plan.perfect_count):
        if u not in paid:
            levels[plan.span_size(u).bit_length()-1].append(u)
    coarse = set()
    for h in reversed(range(len(levels))):
        if len(coarse)+len(levels[h]) > quota:
            need, work = jobs.factors(coarse | paid)
            rank = sorted(levels[h], key=lambda u:(-need[u]*work[u],u))
            top = rank[:quota-len(coarse)]
            filled = coarse | set(top)
            require(jobs.cost(coarse|paid)-jobs.cost(filled|paid)==sum(need[u]*work[u] for u in top),
                    "same-level RFC words should have disjoint marginal savings")
            return 1 << (h+1), coarse, filled
        coarse.update(levels[h])
    return 1, coarse, coarse


def trial(folder, case, plan, dates, tasks, rows, raw):
    elapsed = 0
    hashes = byte_count = 0
    identity = sha256()
    store = Store(RAW/case, folder, dates, plan.roots)
    try:
        for e, index, consistency in tasks:
            store.reset()
            cut = store.cut(e)
            t = process_time()
            if consistency:
                proof = consistency_path(cut,index)
            else:
                body = store.raw.row(index)
                store.raw.provided[index] = body
                proof = inclusion_path(cut,index)
            elapsed += process_time()-t
            if consistency:
                verify_consistency(index,dates[e],raw.at(index).root,cut.root,proof)
            else:
                require(body==rows[index], "changed original record")
                verify_inclusion(dates[e],index,TreeHash.leaf(body),cut.root,proof)
            true = raw.at(dates[e])
            require(proof==(consistency_path(true,index) if consistency else inclusion_path(true,index)),
                    "the native path differs from the literal RFC construction")
            identity.update(sha256(encode([e,index,consistency,proof])).digest())
            used = store.cost()
            hashes += used.get("leaf_hashes",0)+used.get("join_hashes",0)
            byte_count += used["raw_source_bytes_read"]
    finally:
        store.close()
    return dict(cpu_seconds=elapsed, fresh_hashes=hashes, record_bytes_read=byte_count, output=identity.hexdigest())


def run(case, core, count):
    os.sched_setaffinity(0,{core})
    dates,rows,raw,signed,_,plan,edges,mixed,normalizers,paid,_,_,_,_,scale,_ = problem(case,False,True)
    folder = OUT/FULL[case]
    folder.mkdir(parents=True,exist_ok=True)
    selected_file = SOURCE/case/"unrestricted-bounds"/"exchanged"
    selected = read_raw(selected_file,plan,RAW/case)
    quota = len(selected)
    block, top, filled = fill_level(plan,mixed,paid,quota)
    point = Jobs(edges, plan.root_ids, scale_points=True)
    _, _, point_filled = fill_level(plan,point,paid,quota)
    theory = {}
    configs = {}
    allocations = {"whole split levels":top, "best mixed boundary layer":filled,
                   "best point boundary layer":point_filled, "historical placement":selected}
    guard_seed=read_raw(SOURCE/case/"all-words-guard-2",plan,RAW/case)
    guard={u for u in range(plan.perfect_count) if u not in paid and
           plan.span_size(u)>=2*(plan._first[u]+plan.span_size(u)+1).bit_length()}
    require(guard<=guard_seed,"the original worst-time word floor was lost")
    raw_width=max(1,(plan.n.bit_length()+7)//8)
    max_count_width=max(1,(plan.perfect_count.bit_length()+7)//8)
    def reclaim(u):
        return 32-2*raw_width-max_count_width if u<plan.perfect_count else 48
    ceiling=31*quota
    for label,seed,protected in (("byte ceiling",selected,set()),("protected byte ceiling",guard_seed,guard)):
        f=folder/label
        f.mkdir(exist_ok=True)
        write(f,plan,seed)
        starting_bytes=sum(p.stat().st_size for p in f.iterdir() if p.is_file())
        allocations[label],_=reduce_bytes(mixed,seed,paid,protected,max(0,starting_bytes-ceiling),reclaim)
    for label, kept in allocations.items():
        f = folder/label
        f.mkdir(exist_ok=True)
        write(f, plan, kept)
        total = mixed.cost(kept|paid)
        points, worst, e, idx = all_positions(point, kept|paid,plan)
        theory[label] = dict(words=len(kept), mixed_mean=float(Fraction(total,scale)),
            mixed_numerator=str(total), uniform_point_mean=float(Fraction(points,point.denominator*len(dates))),
            worst_point_hashes=worst, worst_point=[dates[e],idx],
            stored_file_bytes=sum(p.stat().st_size for p in f.iterdir() if p.is_file()))
        if "byte ceiling" in label:
            require(theory[label]["stored_file_bytes"]<=ceiling,"materialized limit exceeds 31 bytes per comparison slot")
        configs[label] = f
    cross,pairs = enumerate_consistency(plan,mixed.denominator,normalizers)
    for label,kept in allocations.items():
        require(all_positions(mixed,kept|paid,plan,cross)[0]==int(theory[label]["mixed_numerator"]),
                "literal RFC position and consistency demand disagrees with model")
    rng = Random(99177)
    tasks = []
    for i in range(count):
        e = rng.randrange(len(dates))
        k = rng.randrange(e+1)
        tasks.append((e, (0 if k==0 else dates[k-1]) if i%2 else rng.randrange(dates[e]), bool(i%2)))
    results = {label:[] for label in configs}
    gold = None
    for _ in range(5):
        order=list(configs)
        rng.shuffle(order)
        for label in order:
            value=trial(configs[label],case,plan,dates,tasks,rows,raw)
            if gold is None:
                gold = value["output"]
            require(value["output"]==gold,"archive produced different chronological evidence")
            results[label].append(value)
    med = {k:median(v["cpu_seconds"] for v in group) for k,group in results.items()}
    save_report(folder/"comparison-bytes.json",dict(case=case, signed_size=signed, epochs=len(dates), raw_rows=len(rows),
                target_words=quota, whole_split_width=block, verified_earlier_pairs=pairs,
                raw_auxiliary_byte_ceiling=ceiling,guard_words=len(guard),size_scale=str(scale),
                mixed_requests=count,core=core,rounds=5,theory=theory,trials=results,median_cpu=med))
    print(case,block,[(k,round(v["mixed_mean"],3),round(med[k],3)) for k,v in theory.items()],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("case",choices=FULL)
    p.add_argument("--core",type=int,required=True)
    p.add_argument("--requests",type=int,default=2000)
    args=p.parse_args()
    run(args.case,args.core,args.requests)
