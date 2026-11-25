"""One verified native-word price across old named proofs and original raw inclusion and consistency."""

from fractions import Fraction
from itertools import accumulate
import json
import os
from pathlib import Path
import sys
from time import process_time

from bench_native_block_price import problem
from bench_native_point_cache_gain import OUT as MAP,FULL
from check_matched_vindex_pages import save_report
from check_vindex_dated_storage import LARGE,OLD
from check_vindex_lifetime_cache import NAMES
from native_block_price import priced
from native_complete_block_cache import forest_problem
from native_point_cache_gain import native_graph,Jobs
from packed_digit_runs import require
from raw_priced_runs import write
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import write_cache


OUT=Path('tmp/combined-native-allocations-2026-11-25')


def choose_case(case,core,guard_factor):
    os.sched_setaffinity(0,{core});before=process_time()
    dates,_,_,_,_,raw,_,rs,_,rp,_,_,eligible,causal,_,guess=problem(case,False,True)
    mapplan=NativePlan(LARGE if case=='go' else OLD/NAMES[case]/'dated')
    edges,roots,weights,back=native_graph(mapplan)
    ms=Jobs(edges,roots,weights=weights,scale_points=True)
    require(set(raw.values).isdisjoint(mapplan.hashes),"a true hash word is shared across these measured roles")
    base=json.loads((MAP/FULL[case]/'discount.json').read_bytes())
    limit=base['new_words']+7*len(causal)//8
    guard={i for i in eligible if guard_factor and raw.span_size(i)>=guard_factor*(raw._first[i]+raw.span_size(i)+1).bit_length()}
    compiled=forest_problem(rs,rp|guard)
    order,gains,_=ms.greedy(min(len(edges),limit-len(guard)))
    require(all(a>=b for a,b in zip(gains,gains[1:])),"unstable exact native map marginal sequence")
    data=list(accumulate(gains,initial=0))
    initial=ms.cost(set())
    prices={};low=high=None;winning=None;price=guess
    for trial in range(45):
        if price in prices:break
        raw_cost,r,_=priced(rs,price,compiled=compiled,prepaid=rp|guard)
        r|=guard
        if not ms.denominator:raise ValueError("empty native denominator")
        threshold=price*ms.denominator
        def prefix(inclusive):
            a=0;b=len(gains)
            while a<b:
                m=(a+b)//2;v=gains[m]*rs.denominator
                if v>threshold or (inclusive and v==threshold):a=m+1
                else:b=m
            return a
        strict=prefix(False);all_ties=prefix(True)
        j=min(max(strict,limit-len(r)),all_ties)
        total=len(r)+j
        # Use raw-scaled units while comparing slopes for two exact but different denominators.
        value=raw_cost+Fraction((initial-data[j])*rs.denominator,ms.denominator)
        prices[price]=(total,value)
        if total<=limit:
            high=price if high is None else min(high,price)
            if winning is None or value<winning[0]:winning=(value,price,j,r)
        else:low=price if low is None else max(low,price)
        if total==limit or (trial>=11 and high is not None and low is not None):break
        if low is None:price=max(1,price//2)
        elif high is None:price*=2
        else:
            big,cheap=prices[low];small,costly=prices[high]
            cross=(costly-cheap)//(big-small)
            price=cross if low<cross<high and cross not in prices else (low+high)//2
    require(winning is not None,"no admissible combined priced placement")
    value,lam,j,raw_words=winning;map_words={back[i] for i in order[:j]}
    require(ms.cost(set(order[:j]))==initial-data[j],"map prefix gain does not match all old dates")
    lower=max(0,max(v+q*(n-limit) for q,(n,v) in prices.items()))
    require(value>=lower and len(raw_words)+len(map_words)<=limit,"incorrect combined cost bound")
    dest=OUT/FULL[case]/('guard' if guard_factor else 'mean');dest.mkdir(exist_ok=True,parents=True)
    info=write(dest/'raw-runs',raw,raw_words)
    write_cache(mapplan,dest/'cache',map_words,[],[])
    per=rs.denominator*len(dates)
    save_report(dest/'plan.json',dict(case=case,date_count=len(dates),total_limit=limit,raw_words=len(raw_words),
                 map_words=len(map_words),guard_words=len(guard),price_in_mean_units=float(Fraction(lam,per)),
                 combined_mean_at_own_word_count=float(value/per),certified_lower_over_same_family_at_limit=float(lower/per),
                 native_domains_disjoint=True,raw_index=info,price_candidates=len(prices),cpu_s=process_time()-before,
                 receipt_and_raw_bytes_priced_by_external_runner=True))
    print(case,guard_factor,limit,len(raw_words),len(map_words),float(value/per),flush=True)


if __name__=='__main__':choose_case(sys.argv[1],int(sys.argv[2]),int(sys.argv[3]))
