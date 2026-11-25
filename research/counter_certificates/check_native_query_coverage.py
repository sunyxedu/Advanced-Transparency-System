"""Verify savings and lower bounds for all historical point queries at optimal recovery storage."""

import argparse
from itertools import combinations, product
import json
import os
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import process_time

from bench_vindex_dated_storage import workload
from check_lifetime_query_chains import native_family
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import AREA, NAMES, quantiles
from lifetime_cache_frontier import cache_certificate, minimum_cache, missing_counts
from lifetime_query_chains import point_work
from native_query_coverage import Marginals, all_name_demand, certificate_groups, greedy_cache, partition_sufficient
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_external_audit import verify_lookup
from vindex_lifetime_cache import Reader, native_lifetimes, write_cache


def brute():
    import random
    rng = random.Random(69372)
    cases = 0
    for n in range(6):
        for _ in range(75):
            epochs = rng.randrange(1,6)
            periods = []
            for _ in range(n):
                a = rng.randrange(epochs)
                periods.append((a,rng.randrange(a,epochs)))
            budgets = [rng.randrange(n+2) for _ in range(epochs)]
            minimum,dates = cache_certificate(periods,budgets)
            must,never,groups,quota = certificate_groups(periods,dates,budgets)
            worst = partition_sufficient(periods,budgets,never,groups)
            relaxed = set()
            exact = set()
            for selected in combinations(range(n),minimum):
                s = set(selected)
                mask = [i in s for i in range(n)]
                if all(m<=b for m,b in zip(missing_counts(periods,mask,epochs),budgets,strict=True)):
                    exact.add(selected)
                if set(must)<=s and s.isdisjoint(never) and all(len(s.intersection(g))==quota[t] for t,g in groups.items()):
                    relaxed.add(selected)
            expected = [max(sum(a<=t<=b and i not in s for i,(a,b) in enumerate(periods)) for s in relaxed)
                        for t in range(epochs)]
            require(exact<=relaxed and worst==expected and (exact==relaxed)==all(a<=b for a,b in zip(worst,budgets)),
                    "dual partition lost a minimum cache or misstated its sufficient condition")
            cases += 1
    with TemporaryDirectory() as directory:
        native_family(2,2,area=Path(directory))
        plan = NativePlan(Path(directory)/"2-2"/"original")
    pins,rows,periods = native_lifetimes(plan)
    demands = all_name_demand(plan)
    all_costs = {}
    for bits in product((0,1),repeat=len(rows)):
        fixed = pins | {v for v,b in zip(rows,bits,strict=True) if b}
        state = Marginals(plan,demands,fixed)
        cost = sum(x[1] for x in point_work(plan,fixed))
        require(cost==state.cost,"coverage circuit overcounted native work")
        all_costs[bits] = cost
        for i,b in enumerate(bits):
            if not b:
                single = fixed | {rows[i]}
                require(cost-sum(x[1] for x in point_work(plan,single))==state.gain(rows[i]),"incorrect marginal")
    for budgets in product(range(7),repeat=2):
        base = minimum_cache(periods,budgets)
        _,dates = cache_certificate(periods,budgets)
        mask,stats = greedy_cache(plan,rows,periods,base,budgets,dates,demands,pins)
        opt = min(cost for bits,cost in all_costs.items() if sum(bits)==sum(base) and
                  all(a<=b for a,b in zip(missing_counts(periods,bits,2),budgets)))
        require(stats["lower_work"]<=opt<=stats["work"]==all_costs[tuple(mask)],"invalid global cost bound")
        require(all(a<=b for a,b in zip(missing_counts(periods,mask,2),budgets)),"point planner lost an old SLA")
    print(cases,"exact dual faces,",len(all_costs),"native caches,",49,"global cost bounds")


def run(case, core, repeats):
    os.sched_setaffinity(0,{core})
    folder = AREA/case
    name = NAMES[case]
    src = LARGE if case=="go" else OLD/name/"dated"
    plan = NativePlan(src)
    pins,rows,periods = native_lifetimes(plan)
    original = json.loads((folder/"frontier.json").read_bytes())
    active = missing_counts(periods,bytearray(len(rows)),plan.epochs)
    demand = all_name_demand(plan)
    results = {}
    for label,budgets in (("16",[16]*plan.epochs),("quarter",[v//4 for v in active])):
        base = minimum_cache(periods,budgets)
        dates = original["profiles"][label]["certificate_dates"]
        start = process_time()
        mask,stats = greedy_cache(plan,rows,periods,base,budgets,dates,demand,pins)
        stats["construction_cpu"] = process_time()-start
        fixed = pins | {v for v,b in zip(rows,mask,strict=True) if b}
        costs = point_work(plan,fixed)
        require(sum(x[1] for x in costs)==stats["work"] and
                all(v<=max_work for v,max_work in zip(missing_counts(periods,mask,plan.epochs),budgets,strict=True)),
                "coverage optimizer failed direct native all-name or all-date check")
        stats.update(point_pairs=sum(c[2] for c in costs),worst=max(c[0] for c in costs),words=sum(mask))
        code = label+"-coverage"
        encoding = write_cache(plan,folder/code,pins,rows,mask)
        require(sum(encoding.values())==original["profiles"][label]["direct"]["file"],"changed physical byte budget")
        db = Reader(folder,src,code,mapped=True)
        try:
            max_date = max(range(1,plan.epochs+1),key=lambda t:costs[t][0])
            maximum,_,_,end = costs[max_date]
            key,_ = db._leaf(end)
            db.reset()
            value,wire,_=db.lookup(max_date,key)
            verify_lookup(plan.roots[max_date],key,value,wire)
            require(db.hash_calls==maximum,"maximizing cold proof did not attain calculated hashing")
        finally:
            db.close()
        if label=="quarter":
            queries = workload(name)
            sampled = []
            for_meter = Reader(folder,src,code,mapped=True)
            from hashlib import sha256
            signature = sha256()
            try:
                for t,key in queries:
                    for_meter.reset()
                    value,wire,_=for_meter.lookup(t,key)
                    verify_lookup(plan.roots[t],key,value,wire)
                    sampled.append(for_meter.hash_calls)
                    signature.update(len(wire).to_bytes(8,"big")+wire)
            finally:
                for_meter.close()
            target = original["profiles"][label]["direct"]["service"]["proof_hash"]
            require(signature.hexdigest()==target,"different original wire output")
            stats["sampled_hashes"]=quantiles(sampled)
            paired = {"direct":[], "coverage":[]}
            for j in range(repeats):
                for method in (("direct","coverage") if j%2==0 else ("coverage","direct")):
                    db=Reader(folder,src,label+"-"+method,mapped=True,meter=False)
                    sig=sha256()
                    try:
                        start=process_time()
                        for t,key in queries:
                            db.reset()
                            _,wire,_=db.lookup(t,key)
                            sig.update(len(wire).to_bytes(8,"big")+wire)
                        paired[method].append(process_time()-start)
                    finally:
                        db.close()
                    require(sig.hexdigest()==target,"timed point producer changed wire")
            stats.update(paired_cpu=paired,median_cpu={m:median(v) for m,v in paired.items()},core=core,
                         queries=len(queries),wire_hash=target)
        results[label]=stats
    (folder/"coverage.json").write_text(json.dumps(results,indent=2)+"\n")
    print(case,[(label,a["worst"],round(a["work"]/a["point_pairs"],2),a.get("median_cpu")) for label,a in results.items()],flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=["brute",*NAMES])
    cli.add_argument("--core",type=int,default=min(os.sched_getaffinity(0)))
    cli.add_argument("--repeats",type=int,default=3)
    args=cli.parse_args()
    if args.case=="brute":
        brute()
    else:
        run(args.case,args.core,args.repeats)
