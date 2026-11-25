"""Pay fewer historical hash words while beating both full-budget singleton rankings under the declared query law."""

from bisect import bisect_right
from itertools import accumulate
import json
import os
from pathlib import Path
import sys
from time import process_time

from bench_native_point_cache_gain import BASE,FULL,OUT
from check_matched_vindex_pages import save_report
from check_vindex_dated_storage import LARGE,OLD
from check_vindex_lifetime_cache import NAMES
from native_point_cache_gain import native
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import write_cache


def plan_cache(case,core):
    os.sched_setaffinity(0,{core})
    name=FULL[case];folder=OUT/name
    prior=json.loads((folder/'k1-unit.json').read_bytes())['budgets']['repair8']
    limit=prior['retained'];start=process_time()
    plan=NativePlan(LARGE if case=='go' else OLD/NAMES[case]/'dated')
    jobs,ids=native(plan)
    zero=jobs.cost(set());r,w=jobs.factors(set())
    largest=sorted(range(len(w)),key=lambda u:(-jobs.size[u],u))[:limit]
    first=sorted(range(len(w)),key=lambda u:(-r[u]*w[u],u))[:limit]
    bench=min(jobs.cost(set(first)),jobs.cost(set(largest)))
    order,gains,_=jobs.greedy(limit)
    cumul=list(accumulate(gains,initial=0))
    least=bisect_right(cumul,zero-bench)
    matched=least<=limit
    least=min(limit,least)
    paid=(least+limit+1)//2
    a=jobs.cost(set(order[:paid]))
    require(not matched or a<bench,"the direct old-proof workload did not improve")
    dest=folder/'cut-k1-discount-repair8';dest.mkdir(parents=True,exist_ok=True)
    for f in (BASE/name/'native-controls/cut-none').iterdir():
        if not (dest/f.name).exists():os.link(f,dest/f.name)
    write_cache(plan,dest/'cache',{ids[i] for i in order[:paid]},[],[])
    cache_bytes=sum(f.stat().st_size for f in dest.iterdir())
    require(not matched or paid==limit or cache_bytes<prior['store_bytes'],"additional fewer hashes did not save original bytes")
    save_report(folder/'discount.json',dict(case=case,old_words=limit,new_words=paid,word_breakpoint=least,
                greedy_beats_both_by_full_budget=matched,old_bytes=prior['store_bytes'],new_bytes=cache_bytes,
                uniform_expected_old_min=bench/jobs.nroots,uniform_expected_new=a/jobs.nroots,
                initialization_cpu_s=process_time()-start))
    print(case,limit,paid,prior['store_bytes'],cache_bytes,round(bench/jobs.nroots,3),round(a/jobs.nroots,3),flush=True)


if __name__=='__main__':plan_cache(sys.argv[1],int(sys.argv[2]))
