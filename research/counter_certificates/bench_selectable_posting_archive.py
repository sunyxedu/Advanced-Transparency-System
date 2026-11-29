"""Fit, materialize and certify a single budget over original raw, posting and directory digests."""

import argparse
from fractions import Fraction
import gzip
from hashlib import sha256
import json
from math import lcm
import os
from pathlib import Path
from time import process_time

from bench_all_key_window_archive import AREA as FIXED, ARCHIVES, law_sample, profiles
from bench_backward_radix_store import Native
from bench_combined_native_archive import link
from bench_native_block_price import problem
from bench_native_point_cache_gain import FULL
from check_matched_vindex_pages import save_report
from check_version_page_service import load
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES, RAW
from joint_native_history_exchange import read_map, read_raw
from native_exchange_batches import improve_batch
from native_storage_evictions import reduce_bytes
from native_point_cache_gain import Jobs, native_graph
from native_primary_forest_bound import relax, verify
from native_selectable_posting import PostingPlan, native_map_post_roots, selectable_jobs, target_posting_monotone
from native_window_workload import questions, replay
from packed_digit_runs import require
from raw_native_fringe_store import write as write_raw
from selected_posting_store import address, write as write_posts
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import write_cache
from window_profile_sweep import compile_monotone_families


OUT = Path("tmp/selectable-native-postings-2026-11-29")


def stored(destination, data, plan, mplan, ids, post, at):
    kept = read_raw(destination, plan, data)
    kept.update(at.map_offset+i for i in read_map(destination/"cache", mplan, ids))
    with Native(destination) as db:
        stored_words = db.common.post_backend.words
        total = len(db.common.positions)
        positions = [db.common.meta.number("position_starts", k+1) for k in range(len(post.keys))]
        selected = {i for i, (k, a, w) in enumerate(zip(post.key_indices, post.starts, post.widths, strict=True))
                    if address(total, positions[k], a, w) in stored_words}
        require(len(selected) == len(stored_words), "the physical posting archive contains an unknown historical address")
    return kept | {at.post_offset+i for i in selected}


def run(case, phase, core, budget):
    os.sched_setaffinity(0, {core})
    _, _, _, _, posts, _, pins_map = load(case)
    dates, rows, raw, authority, _, plan, edges, rjob, _, pinned, _, _, _, causal, _, _ = problem(case, False, True)
    name = FULL[case]
    fixed = FIXED/name
    source = fixed/"cut-all-keys"
    greedy = ARCHIVES/name/"cut-greedy-causal"
    with Native(source) as db:
        grain = db.common.grain
    mplan = NativePlan(LARGE if case == "go" else OLD/NAMES[case]/"dated")
    medges, roots, _, ids = native_graph(mplan)
    mjob = Jobs(medges, roots, scale_points=True)
    families = profiles(dates, posts, mjob, roots)
    raw_rates, stats = compile_monotone_families(plan, posts, families)
    t = process_time()
    post = PostingPlan(dates, posts)
    demand = target_posting_monotone(post, families)
    links = native_map_post_roots(post, mplan, ids)
    post_cpu = process_time() - t
    denom = lcm(rjob.denominator, mjob.denominator)
    raw_factor, key_factor = denom//rjob.denominator, denom//mjob.denominator
    raw_base = [raw_factor*a + key_factor*b for a,b in zip(rjob.base, raw_rates, strict=True)]
    graph, at = selectable_jobs(edges, raw_base, post, [key_factor*d for d in demand],
                                medges, [4*key_factor*d for d in mjob.base], links, denominator=denom, nroots=6*len(dates))
    scale = graph.denominator * graph.nroots
    fixed_work = stats["fixed_outer"] * key_factor
    paid = {*pinned, at.dummy}
    fixed_grain = {at.post_offset+i for i in post.original_grain(grain)}
    require(len(fixed_grain)*32 == (source/"post-perfect").stat().st_size, "the baseline posting allocation differs from disk")
    init = (read_raw(source, plan, RAW/case) | {at.map_offset+i for i in read_map(source/"cache",mplan,ids)} | fixed_grain)
    larger = causal | {at.map_offset+i for i in read_map(greedy/"cache",mplan,ids)} | fixed_grain
    base = json.loads((fixed/"plan.json").read_bytes())
    def mean(selected):
        return Fraction(fixed_work + graph.cost(selected | paid), scale)
    old = mean(init)
    require(old == Fraction(base["exact_expected_full_hashes"]), "unfreezing the physical postings changed baseline cost")
    if phase == "control":
        for label, previous in (("population",source), ("greedy",greedy)):
            destination = OUT/name/("cut-original-"+label)
            destination.mkdir(parents=True,exist_ok=True)
            for f in previous.rglob("*"):
                out = destination/f.relative_to(previous)
                if f.is_dir():
                    out.mkdir(exist_ok=True)
                elif f.name!="post-perfect":
                    link(f,out)
            with Native(previous) as db:
                write_posts(destination, db.common, (post.label(i-at.post_offset) for i in fixed_grain))
            with Native(destination) as db:
                require(len(db.common.post_backend.words)==len(fixed_grain), "incomplete regular-grain control")
        print(case, "regular posting words through selected-file reader", len(fixed_grain), flush=True)
        return
    quota = {"reduced":15*len(init)//16, "equal":len(init), "large":len(larger),
             "guarded":15*len(larger)//16, "bytes":len(larger)}[budget]
    folder = OUT/name/budget
    folder.mkdir(parents=True, exist_ok=True)
    destination = folder/"cut-all-addresses"
    if phase == "place":
        initial = larger if budget in ("large","guarded","bytes") else init
        guard = set()
        if budget in ("guarded","bytes"):
            # Preserve the positional bound and keep sufficiently large aligned
            # posting subtrees at their actual per-key completion rank.
            factor = 4 if budget == "bytes" else 1
            guard = {u for u in causal if plan.span_size(u)>=factor*(plan._first[u]+plan.span_size(u)+1).bit_length()}
            guard |= {at.post_offset+i for i in post.original_grain(grain)
                      if post.widths[i] >= factor*(post.starts[i]+post.widths[i]+1).bit_length()}
            require(guard <= initial and len(guard) <= quota, "quota below the declared raw and posting time floor")
        variable = initial - guard
        if len(initial) > quota:
            need, work = graph.factors(paid | initial)
            variable = set(sorted(variable, key=lambda u:(-need[u]*work[u], u))[:quota-len(guard)])
        t = process_time()
        _, chosen, changes = improve_batch(graph, variable, paid | guard)
        chosen |= guard
        optimizer_cpu = process_time()-t
        destination.mkdir(exist_ok=True)
        for f in source.iterdir():
            if f.is_file() and f.name not in ("post-perfect", "cache", "raw-runs", "raw-suffix"):
                link(f, destination/f.name)
        def materialize(selected):
            x = {u for u in selected if u < at.post_offset}
            y = {u-at.post_offset for u in selected if at.post_offset <= u < at.dummy}
            z = {u-at.map_offset for u in selected if u >= at.map_offset}
            write_raw(destination, plan, x)
            write_cache(mplan, destination/"cache", {ids[i] for i in z}, [], [])
            with Native(source) as db:
                write_posts(destination, db.common, (post.label(u) for u in y))
            size = sum(p.stat().st_size for p in destination.iterdir() if p.is_file())
            return len(x),len(y),len(z),size
        nx,ny,nz,size = materialize(chosen)
        disk={}
        if budget == "bytes":
            baseline_bytes=sum(p.stat().st_size for p in greedy.rglob("*") if p.is_file())
            ceiling=baseline_bytes-2*len(larger)
            raw_width=max(1,(plan.n.bit_length()+7)//8)
            run_width=max(1,(plan.perfect_count.bit_length()+7)//8)
            ptotal=sum(map(len,posts.values()))
            post_width=max(1,(((2+ptotal.bit_length())*ptotal).bit_length()+7)//8)
            def reclaim(u):
                if u < plan.perfect_count:
                    return 32-2*raw_width-run_width
                if u < at.post_offset:
                    return 48
                return 32+post_width if u < at.dummy else 32
            begin=process_time()
            chosen,disk=reduce_bytes(graph,chosen,paid,guard,max(0,size-ceiling),reclaim)
            disk["eviction_cpu"]=process_time()-begin
            before_size=size
            nx,ny,nz,size=materialize(chosen)
            require(size<=ceiling and before_size-size>=disk["guaranteed_bytes_reclaimed"],"physical output exceeded its declared byte ceiling")
            disk.update(ceiling=ceiling,baseline_bytes=baseline_bytes,bytes_before_evictions=before_size)
            quota=len(chosen)
        require(stored(destination, RAW/case, plan, mplan, ids, post, at)==chosen, "physical three-way storage differs")
        result = mean(chosen)
        save_report(folder/"plan.json", dict(case=case, budget=budget, signed_size=authority, quota=quota,
            raw_words=nx, posting_words=ny, map_words=nz, posting_addresses=len(post.children),
            old_grain_words=len(fixed_grain), old_quota=len(init), greedy_quota=len(larger), issued=len(dates),
            guaranteed_raw_words=len(guard & causal), guaranteed_posting_words=len(guard - causal),
            fixed_grain_expected=str(old), fixed_grain_mean=float(old), larger_greedy_mean=float(mean(larger)),
            upper=str(result), upper_mean=float(result), post_compile_cpu=post_cpu, optimizer_cpu=optimizer_cpu,
            exchanges=len(changes["swaps"]), physical_bytes=size, disk_budget=disk))
        print(case, budget, quota, ny, float(old), float(result), flush=True)
        return
    chosen = stored(destination, RAW/case, plan, mplan, ids, post, at)
    upper = mean(chosen)
    meta = json.loads((folder/"plan.json").read_bytes())
    if budget=="bytes":
        require(phase=="verify", "a word-count dual is not a lower certificate for this byte ceiling")
        quota=meta["quota"]
    require(len(chosen) == quota and Fraction(meta["upper"]) == upper, "different restored three-part allocation")
    if phase in ("certify","replay"):
        file = folder/"witness.gz"
        if phase == "certify":
            need, work = graph.factors(paid | chosen)
            sell = min(need[u]*work[u] for u in chosen)
            buy = max(need[u]*work[u] for u in range(len(work)) if u not in paid and u not in chosen)
            quote = Fraction(max(1,sell+buy), 2*scale)
            _, cert = relax(graph, chosen, quota, quote, prepaid=paid, depth=2, rounds=24)
            del cert["progression"]
            file.write_bytes(gzip.compress(json.dumps(cert,separators=(",",":")).encode(), mtime=0))
        blob = file.read_bytes()
        lower = verify(graph, chosen, quota, json.loads(gzip.decompress(blob)), prepaid=paid, depth=2) + Fraction(fixed_work,scale)
        require(lower <= upper, "unrestricted posting archive lower bound exceeds a real allocation")
        record = dict(case=case, budget=budget, lower=str(lower), upper=str(upper), lower_mean=float(lower),
                      upper_mean=float(upper), witness_bytes=len(blob), sha256=sha256(blob).hexdigest())
        if phase == "replay":
            require(record==json.loads((folder/"bound.json").read_bytes()),"persisted joint certificate changed")
        save_report(folder/("replayed.json" if phase=="replay" else "bound.json"), record)
        print(case, phase, budget, float(lower), float(upper), flush=True)
        return
    record={}
    ref=json.loads((fixed/"verified-windows.json").read_bytes())
    for label, tasks in (("uniform-source-law", law_sample(dates, posts, families, 416503)),
                         ("held-out mixed", questions(dates, posts, 542993))):
        direct = replay(source, tasks, dates, pins_map, rows, raw, plan, mplan, ids, posts, capture=True, posting_plan=post)
        graph.base = direct["raw_base"] + direct["post_base"] + [0] + direct["map_base"]
        predicted = direct["fixed"] + graph.cost(paid | chosen)
        result = replay(destination, tasks, dates, pins_map, rows, raw, plan, mplan, ids, posts, capture=False)
        require(result["output"]==direct["output"]==ref[label]["wire_sha256"] and result["inventory"]==ref[label]["inventory"]
                and predicted==result["actual"], "three-domain allocation changed evidence or disagreed with physical hash count")
        record[label] = dict(hashes=result["actual"], proof_sha256=result["output"], inventory=result["inventory"],
                             predicted=predicted, fixed_grain=ref[label]["methods"]["all registered names"]["hashes"])
    save_report(folder/"verified.json", record)
    print(case, "verified", budget, {label:r["hashes"] for label,r in record.items()}, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case", choices=FULL)
    p.add_argument("phase", choices=("place","certify","replay","verify","control"))
    p.add_argument("--budget", choices=("reduced","equal","large","guarded","bytes"), required=True)
    p.add_argument("--core", type=int, required=True)
    args = p.parse_args()
    run(args.case, args.phase, args.core, args.budget)
