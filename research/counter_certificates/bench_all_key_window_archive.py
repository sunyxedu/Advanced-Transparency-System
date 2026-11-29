"""Optimize a complete native service on every registered old name, including its correlated raw records."""

import argparse
from bisect import bisect_left
from fractions import Fraction
import gzip
from hashlib import sha256
import json
from math import lcm
import os
from pathlib import Path
from random import Random
from time import process_time

from all_key_posting_windows import all_posting
from window_profile_sweep import compile_rates
from bench_backward_radix_store import Native
from bench_combined_native_archive import OUT as ARCHIVES, link
from bench_complete_window_placement import AREA as TRACE
from bench_native_block_price import problem
from bench_native_point_cache_gain import FULL
from check_all_key_raw_windows import enumerate_rates, enumerate_posting
from check_matched_vindex_pages import save_report
from check_version_page_service import load
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES, RAW
from joint_native_history_exchange import AREA as JOINT, read_raw, read_map
from native_exchange_batches import improve_batch
from native_point_cache_gain import Jobs, native_graph
from native_primary_forest_bound import relax, verify
from native_window_workload import posting_weights, questions, replay
from packed_digit_runs import require
from raw_native_fringe_store import write
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import write_cache


AREA = Path("tmp/all-registered-key-windows-2026-11-25")


def profiles(dates, posts, mjob, roots):
    births = sorted(x[0] for x in posts.values())
    families = [[], [], [], []]
    for e, n in enumerate(dates):
        d = bisect_left(births, n)
        require(d == (mjob.size[roots[e + 1]] if roots[e + 1] >= 0 else 0), "original map and source name populations differ")
        if not d:
            continue
        per = mjob.denominator // d
        for family, (lo, hi, latest) in zip(families, ((0,n,False),(n//3,n-n//7,False),
                                                       (0,n,True),(n//5,n-n//6,True)), strict=True):
            family.append((e,lo,hi,latest,per))
    return families


def law_sample(dates, posts, families, seed):
    rng = Random(seed)
    births = sorted((v[0], k) for k,v in posts.items())
    first = [p for p,_ in births]
    lists = [{e:(lo,hi,last) for e,lo,hi,last,_ in family} for family in families]
    tasks = []
    repeats = max(1, (256 + len(dates) - 1) // len(dates))
    for e,n in enumerate(dates):
        count = bisect_left(first,n)
        for _ in range(repeats):
            if count:
                for family in lists:
                    tasks.append(("name",e,births[rng.randrange(count)][1],*family[e]))
            tasks.append(("position",e,rng.randrange(n)))
            old = rng.randrange(e + 1)
            tasks.append(("consistency",e,dates[old-1] if old else 0))
    return tasks


def run(case, core, phase):
    os.sched_setaffinity(0,{core})
    _, _, _, _, posts, _, pins_map = load(case)
    dates, rows, raw, signed, _, plan, _, rjob, _, paid, _, _, _, causal, _, _ = problem(case,False,True)
    name = FULL[case]
    original = ARCHIVES/name/"cut-joint-exchanged"
    mplan = NativePlan(LARGE if case=="go" else OLD/NAMES[case]/"dated")
    edges,roots,_,ids = native_graph(mplan)
    with Native(original) as reader:
        grain=reader.common.grain
    weights=posting_weights(mplan,ids,grain)
    mjob=Jobs(edges,roots,weights=weights,scale_points=True)
    fam=profiles(dates,posts,mjob,roots)
    full=[(e,a,b,w) for f in fam[:2] for e,a,b,_,w in f]
    latest=[(e,a,b,w) for f in fam[2:] for e,a,b,_,w in f]
    folder=AREA/name
    folder.mkdir(parents=True,exist_ok=True)
    nraw=len(plan.values)
    base=JOINT/name
    init=read_raw(base,plan,RAW/case)|{nraw+i for i in read_map(base/"cache",mplan,ids)}
    strong=ARCHIVES/name/"cut-greedy-causal"
    other=causal|{nraw+i for i in read_map(strong/"cache",mplan,ids)}
    fitted=TRACE/name/"cut-learned"
    fit=read_raw(fitted,plan,RAW/case)|{nraw+i for i in read_map(fitted/"cache",mplan,ids)}
    plans={"separate-law joint":(original,init),"full-budget greedy":(strong,other),"finite-trace":(fitted,fit)}
    destination=folder/"cut-all-keys"
    if phase in ("enumerate","posting-check"):
        pick={0,len(dates)//2,len(dates)-1}
        selected_families=[[(e,a,b,z,1) for e,a,b,z,w in f if e in pick] for f in fam]
        expected_post,_=all_posting(dates,posts,selected_families,grain)
        require(expected_post==enumerate_posting(dates,posts,selected_families,grain),
                "all-name target posting work disagrees with the original native window constructor")
        if phase=="posting-check":
            save_report(folder/"posting-check.json",dict(case=case,dates=[dates[e] for e in sorted(pick)],
                        target_posting_hashes=expected_post))
            print(case,"target posting hashes",expected_post,flush=True)
            return
        # A separate reference calls the original raw multiproof for every registered name in these profiles.
        ff=[(e,a,b,1) for e,a,b,_ in full if e in pick]
        ll=[(e,a,b,1) for e,a,b,_ in latest if e in pick]
        fast,stats=compile_rates(plan,posts,ff,ll)
        direct,joins,count,lookups=enumerate_rates(plan,posts,ff,ll)
        require(fast==direct and joins==stats["fixed_outer"] and count==stats["nonempty"],
                "a real allowed old name or original byte window differs from the compiled rates")
        save_report(folder/"enumeration.json",dict(case=case,dates=[dates[e] for e in sorted(pick)],
            name_queries=lookups,nonempty=count,outer_joins=joins,target_posting_hashes=expected_post,
            distinct_raw_operands=sum(v>0 for v in direct)))
        print(case,"enumerated",lookups,flush=True)
        return
    start=process_time()
    rates,info=compile_rates(plan,posts,full,latest)
    posting_fixed,moves=all_posting(dates,posts,fam,grain)
    compile_cpu=process_time()-start
    bodies=sum(a*len(row) for a,row in zip(info.pop("returned"),rows,strict=True))
    denominator=lcm(mjob.denominator,rjob.denominator)
    raw_factor=denominator//rjob.denominator
    map_factor=denominator//mjob.denominator
    graph=Jobs([*rjob.child,*[tuple(nraw+c for c in pair) for pair in edges]],[],
               weights=[1]*nraw+weights,scale_points=True)
    graph.base=[x*raw_factor+y*map_factor for x,y in zip(rjob.base,rates,strict=True)]
    graph.base += [4*x*map_factor for x in mjob.base]
    graph.denominator,graph.nroots=denominator,6*len(dates)
    scale=graph.denominator*graph.nroots
    fixed=(posting_fixed+info["fixed_outer"])*map_factor
    if phase=="place":
        t=process_time()
        value,selected,stats=improve_batch(graph,init,paid)
        placement=process_time()-t
        destination.mkdir(exist_ok=True)
        for f in original.iterdir():
            if f.is_file() and f.name not in ("cache","raw-runs","raw-suffix"):
                link(f,destination/f.name)
        x={v for v in selected if v<nraw}
        y={v-nraw for v in selected if v>=nraw}
        write(destination,plan,x)
        write_cache(mplan,destination/"cache",{ids[i] for i in y},[],[])
        require(read_raw(destination,plan,RAW/case)==x and read_map(destination/"cache",mplan,ids)==y,
                "stored full-service map or raw words differ from the optimized solution")
        plans["all registered names"]=destination,selected
        mean={k:float(Fraction(fixed+graph.cost(paid|s),scale)) for k,(_,s) in plans.items()}
        pairs=sum(mjob.size[r] for r in roots if r>=0)
        save_report(folder/"plan.json",dict(case=case,source_head=signed,issued=len(dates),registered_name_date_pairs=pairs,
            policy_queries=4*pairs,raw_words=len(x),map_words=len(y),quota=len(init),raw_and_map_hashes=str(value),
            fixed_hashes=str(fixed),scale=str(scale),means=mean,compile_cpu=compile_cpu,selection_cpu=placement,
            exact_expected_full_hashes=str(Fraction(fixed+value,scale)),posting_moves=moves,
            per_named_profile_body_bytes=float(Fraction(bodies,4*len(dates)*mjob.denominator)),
            exchanges=len(stats["swaps"]),passes=stats["passes"],all_rate_stats={k:str(v) for k,v in info.items()}))
        print(case,"all-key plan",4*pairs,mean,compile_cpu,placement,flush=True)
        return
    x=read_raw(destination,plan,RAW/case);y=read_map(destination/"cache",mplan,ids)
    selected=x|{nraw+v for v in y}
    plans["all registered names"]=destination,selected
    upper=Fraction(fixed+graph.cost(paid|selected),scale)
    meta=json.loads((folder/"plan.json").read_bytes())
    require(upper==Fraction(meta["exact_expected_full_hashes"]),"recompiling the original workload changed its cost")
    file=folder/"full-bound.gz"
    if phase=="replay":
        previous=json.loads((folder/"bound.json").read_bytes())
        blob=file.read_bytes()
        cert=json.loads(gzip.decompress(blob))
        lower=verify(graph,selected,len(selected),cert,prepaid=paid,depth=2)+Fraction(fixed,scale)
        require(lower==Fraction(previous["lower"]) and upper==Fraction(previous["upper"])
                and len(selected)==previous["quota"] and lower<=upper
                and len(blob)==previous["witness_bytes"], "stored complete-service optimum interval failed to replay")
        save_report(folder/"replayed.json",dict(case=case,quota=len(selected),sha256=sha256(blob).hexdigest(),
                    lower=str(lower),upper=str(upper)))
        print(case,"replayed",float(lower),float(upper),flush=True)
        return
    if phase=="certify":
        need,work=graph.factors(paid|selected)
        high=min(need[v]*work[v] for v in selected)
        low=max(need[v]*work[v] for v in set(range(len(work)))-paid-selected)
        quote=Fraction(max(1,high+low),2*scale)
        lower,cert=relax(graph,selected,len(selected),quote,prepaid=paid,depth=2,rounds=32)
        require(verify(graph,selected,len(selected),cert,prepaid=paid,depth=2)==lower,
                "wrong independently verified complete-service lower bound")
        lower+=Fraction(fixed,scale)
        del cert["progression"]
        with gzip.open(file,"wt") as w:json.dump(cert,w,separators=(",",":"))
        save_report(folder/"bound.json",dict(case=case,lower=str(lower),upper=str(upper),quota=len(selected),
                   lower_mean=float(lower),upper_mean=float(upper),relative_gap=float(upper/lower-1) if lower>0 else None,
                   witness_bytes=file.stat().st_size))
        print(case,"all-key certificate",float(lower),float(upper),flush=True)
        return
    results={}
    for label,tasks in (("uniform-source-law",law_sample(dates,posts,fam,416503)),
                        ("held-out mixed",questions(dates,posts,542993))):
        captured=replay(original,tasks,dates,pins_map,rows,raw,plan,mplan,ids,posts,capture=True)
        graph.base=captured['raw_base']+captured['map_base']
        actual={}
        for k,(files,s) in plans.items():
            expected=captured['fixed']+graph.cost(paid|s)
            answer=replay(files,tasks,dates,pins_map,rows,raw,plan,mplan,ids,posts,capture=False)
            require(expected==answer['actual'] and captured['output']==answer['output'],
                    "an actual full historical query changed bytes or native cost")
            actual[k]=dict(hashes=expected,physical_bytes=sum(p.stat().st_size for p in files.rglob("*") if p.is_file()))
        results[label]=dict(queries=len(tasks),inventory=captured['inventory'],wire_sha256=captured['output'],methods=actual)
    save_report(folder/"verified-windows.json",results)
    print(case,"full raw, map and POST verified",[(k,{m:s['hashes'] for m,s in v['methods'].items()}) for k,v in results.items()],flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("case");parser.add_argument("phase",choices=("place","certify","verify","enumerate","posting-check","replay"))
    parser.add_argument("--core",type=int,required=True);p=parser.parse_args();run(p.case,p.core,p.phase)
