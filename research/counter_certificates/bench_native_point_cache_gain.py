"""Give the old unchanged native provider the same fully charged archive budgets as the new source-backed store."""

import argparse
import os
from pathlib import Path
from time import process_time

from bench_backward_radix_store import native_measure
from check_matched_vindex_pages import save_report
from check_vindex_dated_storage import LARGE,OLD
from check_vindex_lifetime_cache import NAMES
from compare_backward_workload import NAMES as FULL
from external_prefix_caps import encode
from native_point_cache_gain import native,native_graph
from native_transfer_cache_gain import TransferJobs
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import _rank
from vindex_lifetime_cache import write_cache
import json


OUT=Path('tmp/batch-spine-matched-native-2026-11-25')
BASE=Path('tmp/backward-radix-store-2026-11-25')
NEW=Path('tmp/batch-spine-store-2026-11-25')


def cache_count(plan,available):
    bits,meta=_rank(bytearray(len(plan.hashes)))
    fixed=8+len(bits)
    def length(k):
        header=encode([[plan.identity,len(plan.hashes)],{'present':[8,len(bits),*meta],'words':[fixed,32*k]}])
        return fixed+32*k+len(header)+4
    low=0;hi=len(plan.hashes)+1
    while hi-low>1:
        m=(hi+low)//2
        if length(m)<=available:low=m
        else:hi=m
    require(length(low)<=available,"physical hash-bitmap budget exceeded")
    return low,length(low)


def run(case,k,weight,core,selection,transfer=False):
    os.sched_setaffinity(0,{core})
    name=FULL[case]
    root=BASE/name
    base=root/'native-controls/cut-none'
    fixed=sum(p.stat().st_size for p in base.iterdir())
    plan=NativePlan(LARGE if case=='go' else OLD/NAMES[case]/'dated')
    limits={}
    for arm in ('relation','repair8','repair32','repair128'):
        data=json.loads((NEW/name/(arm+'-build.json')).read_bytes())
        target=sum(data['physical'].values())
        count,paid=cache_count(plan,target-fixed)
        limits[arm]=(count,paid,target)
    t=process_time()
    if transfer:
        require(selection=='greedy',"choose a marginal when pricing separate transfers")
        edges,roots,ws,native_handles=native_graph(plan,weight)
        jobs=TransferJobs(edges,roots,k,weights=ws)
    else:jobs,native_handles=native(plan,k,posting_weight=weight)
    horizon=max(cnt for cnt,_,_ in limits.values())
    if selection=='greedy':
        order,gain,trace=jobs.greedy(horizon)
    else:
        need,under=jobs.factors(set())
        score=(jobs.size if selection=='largest' else [x*y for x,y in zip(need,under,strict=True)])
        order=sorted(range(len(score)),key=lambda i:(-score[i],i))[:horizon]
        gain=None;trace={}
    compile_s=process_time()-t
    initial=jobs.cost(set())
    folder=OUT/name;folder.mkdir(exist_ok=True,parents=True)
    mode=f'k{k}-'+('posting' if weight else 'unit')+('' if selection=='greedy' else '-'+selection)+('-transfer' if transfer else '')
    result={}
    for arm,(count,paid,target) in limits.items():
        dest=folder/('cut-'+mode+'-'+arm);dest.mkdir(exist_ok=True)
        for f in base.iterdir():
            installed=dest/f.name
            if not installed.exists():os.link(f,installed)
        chosen={native_handles[i] for i in order[:count]}
        write_cache(plan,dest/'cache',chosen,[],[])
        require((dest/'cache').stat().st_size==paid,"cache tariff differs from the exact selected capacity")
        full=sum(p.stat().st_size for p in dest.iterdir());require(full<=target,"original budget exceeded")
        cost=jobs.cost(set(order[:count]));delta=(sum(gain[:count]) if gain is not None else initial-cost)
        require(abs(initial-cost-delta)<1e-7*max(1,initial),"aggregate native gain differs from direct evaluation")
        sample=folder/f'{mode}-{arm}.json'
        native_measure(dest,root/'reference',root/'mpt-pins',sample,held=True)
        b=json.loads(sample.read_bytes())
        result[arm]=dict(store_bytes=full,spine_bytes=target,retained=len(chosen),slack=target-full,
                         expected_fresh_per_dated_batch=cost/jobs.nroots,saved_fraction=delta/initial,
                         workload_cpu_s=sum(v['cpu_s'] for v in b['packets']),
                         verified_windows=b['verified_windows'],raw_bodies=b['raw_bodies'])
    save_report(folder/(mode+'.json'),dict(case=case,selection=selection,individually_transferable=transfer,width=k,weights='posting' if weight else 'unit',
                true_epoch_roots=jobs.nroots,candidates=len(jobs.child),compile_cpu_s=compile_s,
                greedy_counts=trace,budgets=result))
    print(case,mode,round(compile_s,2),[(a,v['store_bytes'],round(v['workload_cpu_s'],3)) for a,v in result.items()],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case');p.add_argument('--k',type=int,default=1)
    p.add_argument('--transfer',action='store_true');p.add_argument('--selection',choices=('greedy','largest','first'),default='greedy');p.add_argument('--weighted',action='store_true');p.add_argument('--core',type=int,required=True)
    a=p.parse_args();run(a.case,a.k,a.weighted,a.core,a.selection,a.transfer)
