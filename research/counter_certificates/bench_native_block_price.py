"""Buy a provably optimal set of old RFC blocks at a quoted word price on the actual signed source."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time

from check_causal_native_archive import authority
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_version_page_service import load
from check_vindex_lifetime_cache import RAW
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from native_block_price import priced
from native_complete_block_cache import forest_problem
from native_consistency_cache import mixed_points,enumerate_consistency
from native_point_cache_gain import Jobs
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import Store,write
from rfc_catalog_query import consistency_path,verify_consistency,inclusion_path,verify_inclusion
from vindex_cold_windows import authenticate_raw


OUT=Path('tmp/native-complete-block-price-2026-11-25')


def actual(folder,case,model,rows,tree,requests,mode):
    path=folder/(mode+'.cache')
    store=Store(RAW/case,path,model.dates,model.roots)
    total=0;other=0;io=0;cpu=0;sig=sha256()
    try:
        for epoch,p,consistency in requests:
            n=model.dates[epoch];native=tree.at(n)
            begin=process_time();store.reset();cut=store.cut(epoch)
            if consistency:proof=consistency_path(cut,p)
            else:
                original=store.raw.row(p);store.raw.provided[p]=original
                proof=inclusion_path(cut,p)
            cpu+=process_time()-begin
            if consistency:
                require(proof==consistency_path(native,p),"different original consistency proof")
                verify_consistency(p,n,tree.at(p).root,native.root,proof)
            else:
                require(original==rows[p] and proof==inclusion_path(native,p),"different original included raw bytes or native proof")
                verify_inclusion(n,p,TreeHash.leaf(original),native.root,proof)
            v=store.cost()
            if consistency:other+=v.get('join_hashes',0)+v.get('leaf_hashes',0)
            else:total+=v.get('join_hashes',0)+v.get('leaf_hashes',0)
            io+=v['raw_source_bytes_read'];sig.update(encode([epoch,p,consistency,proof]))
    finally:store.close()
    return dict(cpu_s=cpu,inclusion_fresh_hashes=total,consistency_fresh_hashes=other,read_bytes=io,
                genuine_proof_sha256=sig.hexdigest())


def all_positions(jobs,kept,plan,consistency=None):
    """Direct independent recursion on every original subtree, with exact aggregate and worst single queries."""
    whole=[];total=[];maximum=[];offset=[]
    for u,cs in enumerate(jobs.child):
        if cs:
            l,r=cs
            whole.append(0 if u in kept else jobs.weights[u]+whole[l]+whole[r])
            total.append(total[l]+total[r]+jobs.size[l]*whole[r]+jobs.size[r]*whole[l])
            left,right=maximum[l]+whole[r],maximum[r]+whole[l]
            maximum.append(max(left,right))
            offset.append(offset[l] if left>=right else jobs.size[l]+offset[r])
        else:
            whole.append(0 if u in kept else jobs.weights[u])
            maximum.append(0);offset.append(0);total.append(0)
    numerator=sum(total[r]*(jobs.denominator//n) for r,n in zip(plan.root_ids,plan.dates,strict=True))
    if consistency is not None:numerator+=sum(v*c for v,c in zip(whole,consistency,strict=True))
    epoch=max(range(len(plan.dates)),key=lambda e:maximum[plan.root_ids[e]])
    r=plan.root_ids[epoch]
    return numerator,maximum[r],epoch,offset[r]


def problem(case,weighted,mixed):
    _,dates,rows,raw,_,size,_=load(case)
    source='go' if case.startswith('go') else case;proof=authority(case,dates)[0]
    require(authenticate_raw(source,len(rows),raw.at(len(rows)).root,proof,config('go' if source=='go' else 'sabre')[-1])==size,
            "wrong original signed chronology")
    first=process_time();plan=RawPlan(rows,dates)
    require(plan.roots==[raw.at(n).root for n in dates] and all(i==v for i,v in enumerate(plan.canon)),
            "this pricing run requires unique native contents or separate address storage")
    edges=[() if a<0 else (a,b) for a,b in zip(plan._left,plan._right,strict=True)]
    weights=[((len(rows[plan._first[i]])+73)//64 if not edge else 2) if weighted else 1 for i,edge in enumerate(edges)]
    if mixed:
        jobs,Z=mixed_points(edges,plan.root_ids,plan._first,dates,weights)
    else:jobs=Jobs(edges,plan.root_ids,weights=weights,scale_points=True)
    free=plan.pin_ids
    compiled=forest_problem(jobs,free);common_cpu=process_time()-first
    eligible=[i for i in range(plan.perfect_count) if i not in free]
    causal={i for i in eligible if plan.span_size(i)>=(plan._first[i]+plan.span_size(i)+1).bit_length()}
    wd=median(weights[i] for i,cs in enumerate(edges) if not cs)
    scale=jobs.nroots*jobs.denominator
    price=(scale*(len(rows)+1).bit_length()**2*int(max(1,wd))+len(rows)-1)//len(rows)
    return dates,rows,raw,size,proof,plan,edges,jobs,Z if mixed else None,free,compiled,common_cpu,eligible,causal,scale,price


def run(case,core,samples,weighted,mixed=False):
    os.sched_setaffinity(0,{core})
    dates,rows,raw,size,proof,plan,edges,jobs,Z,free,compiled,common_cpu,eligible,causal,scale,price=problem(case,weighted,mixed)
    solvers={}
    chosen=None
    for alg in ('bins','ancestor-states'):
        begin=process_time()
        v,s,stat=priced(jobs,price,compact=alg=='bins',compiled=compiled,prepaid=free)
        solvers[alg]=dict(placement_cpu_s=process_time()-begin,**stat)
        if chosen is None:chosen=s;value=v
        else:require(s==chosen and v==value,"independent integral tree optimizers disagree")
    K=len(chosen);need,work=jobs.factors(free)
    static=set(sorted(eligible,key=lambda i:(-need[i]*work[i],i))[:K])
    size_order=set(sorted(eligible,key=lambda i:(-jobs.size[i],i))[:K])
    begin=process_time();order,_,_=jobs.greedy(K,pinned=free,eligible=eligible)
    greedy_s=process_time()-begin
    arms={'price':chosen,'initial':static,'largest':size_order,'greedy':set(order),'causal':causal}
    folder=OUT/case/(('mixed-' if mixed else '')+('sha-blocks' if weighted else 'calls'));folder.mkdir(exist_ok=True,parents=True)
    rng=Random(677052);queries=[]
    for i in range(samples):
        e=rng.randrange(len(dates));q=(i%2==0 if mixed else i%7==0)
        if mixed and q:
            t=rng.randrange(e+1);pos=0 if not t else dates[t-1]
        else:pos=rng.randrange(dates[e]+int(q))
        queries.append((e,pos,q))
    report={};wire=None
    authority_bytes=len(encode([dates,plan.roots,proof]))
    files=(RAW/case/'raw.frames').stat().st_size+(RAW/case/'raw.offsets').stat().st_size
    branch_obj=value+price*K
    demand,pairs=enumerate_consistency(plan,jobs.denominator,Z) if mixed else (None,0)
    for mode,s in arms.items():
        fresh=jobs.cost(free|s);obj=fresh+price*len(s)
        require(obj>=branch_obj and (len(s)>K or fresh>=value),"feasible native policy beats the certified optimum")
        layout=write(plan,s,folder/(mode+'.cache'))
        integer_cost,maximum,epoch,where=all_positions(jobs,free|s,plan,demand)
        require(integer_cost==fresh,"an independent all-position and all-date recurrence differs from the optimizer")
        db=Store(RAW/case,folder/(mode+'.cache'),plan.dates,plan.roots)
        try:
            proof=inclusion_path(db.cut(epoch),where)
            require(proof==inclusion_path(raw.at(dates[epoch]),where),"incorrect attaining genuine old proof")
            observed=db.cost();weight=(observed.get('sha_blocks',0) if weighted else
                                       observed.get('join_hashes',0)+observed.get('leaf_hashes',0))
            require(weight==maximum,"incorrect true worst-case priced native cost")
        finally:db.close()
        physical=actual(folder,case,plan,rows,raw,queries,mode)
        if wire is None:wire=physical['genuine_proof_sha256']
        else:require(wire==physical['genuine_proof_sha256'],"different old RFC operand sequence")
        report[mode]=dict(words=len(s),expected_fresh=float(fresh/scale),exact_scaled_cost=str(fresh),
                          price_objective=float(obj/scale),word_file=layout['file_bytes'],
                          total_tariff=files+authority_bytes+layout['file_bytes'],genuine_all_date_worst=maximum,
                          verified_attaining_query=[dates[epoch],where],**physical)
    save_report(folder/'result.json',dict(case=case,actual_original=size,N=len(rows),E=len(dates),H=len(edges),
                includes_all_prior_consistency=mixed,independently_enumerated_size_pairs=pairs,
                common_raw_bytes=files,calendar_and_credential_bytes=authority_bytes,prepaid_digest_count=len(free),
                denominator_bits=jobs.denominator.bit_length(),scaled_price=str(price),expected_price=float(price/scale),
                exact_scaled_price_objective=str(branch_obj),denominator=str(jobs.denominator),eligible=plan.perfect_count,
                solver=solvers,original_graph_and_rates_cpu_s=common_cpu,greedy_cpu_s=greedy_s,
                samples=samples,inclusion=sum(not q for _,_,q in queries),placements=report))
    print(case,weighted,K,{k:(round(s['expected_fresh'],3),round(s['cpu_s'],3)) for k,s in report.items()},
          {k:round(v['placement_cpu_s'],3) for k,v in solvers.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case');p.add_argument('--core',type=int,required=True)
    p.add_argument('--samples',type=int,default=700);p.add_argument('--mixed',action='store_true');p.add_argument('--weighted',action='store_true')
    a=p.parse_args();run(a.case,a.core,a.samples,a.weighted,a.mixed)
