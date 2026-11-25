"""Certify real storage/expected-work tradeoffs against the fully charged online complete-block policy."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time

from bench_native_block_price import OUT,all_positions,problem
from causal_raw_levels import Server
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_vindex_lifetime_cache import AREA as LEVELS,RAW
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from native_block_price import priced
from native_complete_block_cache import forest_problem
from raw_rfc_query_prices import Prices
from native_consistency_cache import enumerate_consistency
from packed_digit_runs import require
from rank_page_cover import Directory
from raw_rfc_lifetime_store import Store,write
import raw_priced_runs as run_store
from rfc_catalog_query import inclusion_path,consistency_path,verify_inclusion,verify_consistency
from vindex_cold_windows import authenticate_raw


HERE=Path(__file__).resolve()


def link(f,new):
    if new.exists():require(os.path.samefile(f,new),"unrelated existing shared raw file")
    else:os.link(f,new)


def checked_origin(folder,source,note):
    dates,pins,signature=decode((folder/'origin').read_bytes())
    require(authenticate_raw(source,dates[-1],pins[-1],signature,Path(note))>=dates[-1],"bad independent original signer")
    raw=Directory(TreeHash,False);index=0
    with (folder/'raw.frames').open('rb') as f:
        while length:=f.read(4):
            require(len(length)==4,"truncated raw frame")
            n=int.from_bytes(length,'big');data=f.read(n);require(len(data)==n,"short original data")
            raw.append_leaf(TreeHash.leaf(data))
            if index<len(dates) and raw.count==dates[index]:
                require(raw.root()==pins[index],"unrelated protected original raw date");index+=1
    require(index==len(dates) and raw.count==dates[-1],"different real log extent")
    return dates,pins


def sample(folder,case,mode,requests):
    dates,pins,_=decode((folder/'origin').read_bytes())
    if mode=='causal-direct':owner=Server(folder/'levels',folder,dates,pins)
    elif mode.endswith('-runs'):
        owner=run_store.Store(folder,folder/(mode+'.cache'),dates,pins)
    else:owner=Store(folder,folder/(mode+'.cache'),dates,pins)
    cpu=0;gates=blocks=0;out=sha256();queries=decode(requests.read_bytes())
    try:
        for e,p,prior in queries:
            start=process_time();owner.reset();c=owner.cut(e)
            if prior:
                result=consistency_path(c,p)
            else:
                body=owner.raw.row(p);owner.raw.provided[p]=body;result=inclusion_path(c,p)
            cpu+=process_time()-start
            if mode=='causal-direct':
                gates+=owner.work['hashes'];blocks+=owner.work['blocks']
            else:
                w=owner.cost();gates+=w.get('leaf_hashes',0)+w.get('join_hashes',0);blocks+=w.get('sha_blocks',0)
            if prior:
                from bisect import bisect_left
                previous=TreeHash.empty if not p else pins[bisect_left(dates,p)]
                verify_consistency(p,dates[e],previous,pins[e],result)
            else:verify_inclusion(dates[e],p,TreeHash.leaf(body),pins[e],result)
            out.update(encode([e,p,prior,result]))
    finally:owner.close()
    return dict(cpu_s=cpu,fresh=gates,sha_blocks=blocks,digest=out.hexdigest())


def compute(case,core,samples,rounds,guard_factor=0):
    os.sched_setaffinity(0,{core})
    dates,rows,raw,size,proof,plan,_,jobs,Z,free,compiled,common_cpu,eligible,causal,scale,guess=problem(case,False,True)
    n=len(causal);budget=7*n//8
    guard={i for i in eligible if guard_factor and plan.span_size(i)>=guard_factor*(plan._first[i]+plan.span_size(i)+1).bit_length()}
    require(len(guard)<=budget,"requested guard exceeds the physical budget")
    if guard:compiled=forest_problem(jobs,free|guard)
    folder=OUT/case/('causal-competition' if not guard_factor else f'guard-{guard_factor}');folder.mkdir(parents=True,exist_ok=True)
    source='go' if case.startswith('go') else case
    for f in ('raw.frames','raw.offsets'):link(RAW/case/f,folder/f)
    (folder/'origin').write_bytes(encode([dates,plan.roots,proof]))
    levels=folder/'levels';levels.mkdir(exist_ok=True)
    for f in (LEVELS/case/'whole/causal-raw-heights').iterdir():
        if f.is_file():link(f,levels/f.name)
    evaluated={};best=None;low=high=None;t=process_time();price=guess
    for _ in range(12):
        if price in evaluated:break
        c,s,_=priced(jobs,price,compiled=compiled,prepaid=free|guard);s|=guard;k=len(s)
        evaluated[price]=(k,c)
        if k<=budget:
            high=price if high is None else min(high,price)
            if best is None or c<best[0]:best=(c,s,price)
        else:low=price if low is None else max(low,price)
        if k==budget:break
        if low is None:price=max(1,price//2)
        elif high is None:price*=2
        else:
            k1,c1=evaluated[low];k2,c2=evaluated[high]
            intercept=(c2-c1)//(k1-k2)
            price=intercept if low<intercept<high and intercept not in evaluated else (low+high)//2
    require(best is not None,"no feasible priced archive")
    elapsed=process_time()-t;c,keep,opt_price=best
    lower=max(0,max(cost+lam*(k-budget) for lam,(k,cost) in evaluated.items()))
    require(lower<=c and len(keep)<=budget,"invalid hard-budget lower bound")
    comparison=jobs.cost(causal|free);model,_=enumerate_consistency(plan,jobs.denominator,Z)
    require(all_positions(jobs,keep|free,plan,model)[0]==c and all_positions(jobs,causal|free,plan,model)[0]==comparison,
            "independent all-position and all-size-pair price differs")
    banks={mode:write(plan,words,folder/(mode+'.cache')) for mode,words in [('smaller',keep),('causal-indexed',causal)]}
    runs_data={m:run_store.write(folder/(m+'.cache'),plan,s) for m,s in (('smaller-runs',keep),('causal-runs',causal))}
    worst={}
    for name,selected in (('smaller-runs',keep),('causal-runs',causal)):
        model=Prices(plan,selected,rows,'hashes')
        store=run_store.Store(folder,folder/(name+'.cache'),dates,plan.roots)
        try:
            pair=[]
            for role in ('inclusion','consistency'):
                bound,epoch,p=max((value,e,p) for e in range(len(dates)) for value,p in
                    [(model.inclusion_worst(e) if role=='inclusion' else model.consistency_worst(e))])
                store.reset();cut=store.cut(epoch)
                if role=='inclusion':
                    path=inclusion_path(cut,p);verify_inclusion(dates[epoch],p,TreeHash.leaf(rows[p]),plan.roots[epoch],path)
                else:
                    path=consistency_path(cut,p);verify_consistency(p,dates[epoch],raw.at(p).root,plan.roots[epoch],path)
                require(bound==store.work['leaf_hashes']+store.work['join_hashes'],"different attaining real native cost")
                pair.append([role,bound,dates[epoch],p])
            worst[name]=pair
        finally:store.close()
    predecessor=config('go' if source=='go' else 'sabre')[-1]
    r=subprocess.run([sys.executable,HERE,'origin',folder.resolve(),source,predecessor.resolve()],capture_output=True,check=True)
    require(json.loads(r.stdout)==[len(dates),len(rows)],"different independent raw replay")
    rng=Random(65401);requests=[]
    for i in range(samples):
        e=rng.randrange(len(dates));prior=bool(i%2)
        if prior:
            f=rng.randrange(e+1);p=0 if not f else dates[f-1]
        else:p=rng.randrange(dates[e])
        requests.append([e,p,prior])
    runs={m:[] for m in ('smaller','smaller-runs','causal-indexed','causal-runs','causal-direct')};gold=None
    with TemporaryDirectory() as temp:
        qs=Path(temp)/'queries';qs.write_bytes(encode(requests))
        for _ in range(rounds):
            order=list(runs);rng.shuffle(order)
            for mode in order:
                proc=subprocess.run([sys.executable,HERE,'sample',folder.resolve(),case,mode,qs],cwd=temp,
                                    capture_output=True)
                require(proc.returncode==0,proc.stderr.decode()[-650:])
                row=json.loads(proc.stdout)
                if gold is None:gold=row['digest']
                require(row['digest']==gold,"different official original proof fields")
                runs[mode].append(row)
    base=sum((folder/f).stat().st_size for f in ('raw.frames','raw.offsets','origin'))
    tariffs={m:base+data['file_bytes'] for m,data in banks.items()}
    tariffs.update({m:base+x['bytes'] for m,x in runs_data.items()})
    tariffs['causal-direct']=base+sum(f.stat().st_size for f in levels.iterdir())
    result=dict(case=case,source_size=size,core=core,original_issued=len(dates),n=len(rows),common_graph_cpu=common_cpu,
                prior_unique_words=n,sought_budget=budget,new_words=len(keep),new_word_price=float(opt_price/scale),
                proven_optimum_at_own_size=float(c/scale),guard_factor=guard_factor,guard_words=len(guard),
                true_worst_over_all_positions_and_all_first_sizes=worst,lower_bound_at_requested_size=float(lower/scale),prior_cost=float(comparison/scale),
                exact_numerator=str(c),verified_all_size_pairs=len(dates)*(len(dates)+1)//2,
                word_placement_cpu_s=elapsed,priced_candidates=len(evaluated),full_file_bytes=tariffs,run_indexes=runs_data,
                samples=samples,rounds=rounds,runs=runs,medians={m:median(v['cpu_s'] for v in vs) for m,vs in runs.items()})
    save_report(folder/'result.json',result)
    print(case,n,len(keep),round(comparison/scale,2),round(c/scale,2),tariffs,result['medians'],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='sample':print(json.dumps(sample(Path(sys.argv[2]),sys.argv[3],sys.argv[4],Path(sys.argv[5]))))
    elif sys.argv[1]=='origin':
        d,p=checked_origin(Path(sys.argv[2]),sys.argv[3],sys.argv[4]);print(json.dumps([len(d),d[-1]]))
    else:
        cli=argparse.ArgumentParser();cli.add_argument('case');cli.add_argument('--core',type=int,required=True)
        cli.add_argument('--guard-factor',type=int,default=0);cli.add_argument('--samples',type=int,default=1000);cli.add_argument('--rounds',type=int,default=5)
        a=cli.parse_args();compute(a.case,a.core,a.samples,a.rounds,a.guard_factor)
