"""Optimize forced output-word misses for every raw inclusion, registered lookup and posting guard gap."""

import argparse
import json
from time import process_time

from check_version_page_service import load
from check_vindex_lifetime_cache import AREA, NAMES, snapshot_bits
import external_prefix_caps as cbor
from lifetime_cache_frontier import minimum_cache, missing_counts, snapshot_cache
from lifetime_query_chains import point_work
from native_query_coverage import all_name_demand
from native_retention_flow import maximize_retained, verify_optimality
from packed_digit_runs import require
from posting_lifetime_plan import PostingPlan
from raw_rfc_lifetimes import RawPlan
from vindex_dated_plan import NativePlan
from vindex_joint_lifetime import write_posting_cache
from vindex_lifetime_cache import native_lifetimes, write_cache


def raw_weight(plan):
    demand=[0]*len(plan.canon)
    for i in range(len(plan.canon)):
        kids=plan.operands(i)
        if kids:
            left,right=kids
            life=len(plan.dates)-plan.birth[i] if i<plan.perfect_count else 1
            demand[left]+=life*plan.span_size(right)
            demand[right]+=life*plan.span_size(left)
    return demand


def unfolded_work(plan,post,raw,frozen,dm,pm,rm):
    map_weights,post_weights,raw_weights=dm,pm,rm
    map_kept,post_kept,raw_kept=frozen
    post_fresh=[0]*len(post.hashes)
    for i,kids in enumerate(post.children):
        if i not in post_kept:
            post_fresh[i]=1+sum(post_fresh[c] for c in kids)
    raw_fresh=[0]*len(raw.canon)
    for i in range(len(raw.canon)):
        if raw.canon[i]==i and i not in raw_kept:
            raw_fresh[i]=1+sum(raw_fresh[c] for c in raw.operands(i))
    map_fresh=[0]*len(plan.hashes)
    for physical in range(1,len(plan.hashes)+1):
        i=plan.id_by_old[physical]
        if i not in map_kept:
            if i < plan.branch_rows:
                l,r=plan.pairs[i]
                map_fresh[i]=1+map_fresh[l]+map_fresh[r]
            else:
                map_fresh[i]=1+post_fresh[post.roots[i-plan.branch_rows]]
    return [sum(a*b for a,b in zip(weights,values,strict=True)) for weights,values in
            ((map_weights,map_fresh),(post_weights,post_fresh),(raw_weights,raw_fresh))]


def run(case):
    root=AREA/case
    folder=root/"joint"
    dest=root/"whole"
    src,dates,raw_rows,_,_,_,_=load(case)
    plan=NativePlan(src)
    pins,mrows,mperiods=native_lifetimes(plan)
    post=PostingPlan(plan)
    raw=RawPlan(raw_rows,dates)
    whole=json.loads((dest/"frontier.json").read_bytes())
    require(not whole["cross_aliases"] and len(set(raw.canon))==len(raw.canon),
            "this all-query multiplicity shortcut requires the checked distinct raw coordinates")
    rr=[]
    rperiods=[]
    for i,_,a,b,_ in raw.native_terms():
        if i not in raw.pin_ids:
            require(a is not None,"use the two-family temporal solver on nonconvex supports")
            rr.append(i)
            rperiods.append((a,b))
    periods=mperiods+post.periods+rperiods
    require(len(periods)==whole["eligible_words"],"joint public pins and candidate scopes differ")
    md,rd=all_name_demand(plan),raw_weight(raw)
    weights=[md[i] for i in mrows]+post.demand+[rd[i] for i in rr]
    terminal=[i>=plan.branch_rows for i in mrows]+[not kids for kids in post.children]+[not raw.operands(i) for i in rr]
    literal_indices=[i for i,flag in enumerate(terminal) if flag]
    literal_periods=[periods[i] for i in literal_indices]
    literal_prices=[weights[i] for i in literal_indices]
    active=missing_counts(periods,bytearray(len(periods)),len(dates))
    map_questions=sum(c[2] for c in point_work(plan,pins))
    report=dict(point_types=dict(raw_inclusions=sum(dates),registered_lookups=map_questions,
                                 adjacent_guard_gaps=post.gap_questions),profiles={})
    m=len(mrows)
    stop=m+len(post.hashes)
    for tag,budgets in (("64",[64]*len(dates)),("quarter",[n//4 for n in active])):
        initial=minimum_cache(periods,budgets)
        start=process_time()
        keep,certificate=maximize_retained(periods,budgets,weights,seed=initial)
        elapsed=process_time()-start
        checked=verify_optimality(periods,budgets,weights,keep,certificate["potentials"])
        require(checked["retained_count"]==whole["profiles"][tag]["digest_words"],"changed primary recovery optimum")
        def parts(mask):
            return (pins|{i for i,b in zip(mrows,mask[:m],strict=True) if b},
                    {i for i,b in enumerate(mask[m:stop]) if b},raw.pin_ids|{i for i,b in zip(rr,mask[stop:],strict=True) if b})
        chosen=parts(keep)
        original=unfolded_work(plan,post,raw,parts(initial),md,post.demand,rd)
        charged=unfolded_work(plan,post,raw,chosen,md,post.demand,rd)
        lower=sum(weights)-checked["retained_weight"]
        require(lower<=sum(charged) and sum(keep)==sum(initial),"native width or query lower bound failed")
        def store(mask,mode,items):
            prefix="whole-"+tag+"-"+mode
            map_bank=write_cache(plan,folder/prefix,pins,mrows,mask[:m])
            post_bank=write_posting_cache(plan,post,folder/(prefix+"-posts"),mask[m:stop])
            (dest/(prefix+"-raw-ids")).write_bytes(cbor.encode(sorted(items[2])))
            return sum(map_bank.values())+sum(post_bank.values())
        paid_bank=store(keep,"priced",chosen)
        prefix="whole-"+tag+"-priced"
        (dest/(prefix+"-linear-certificate.cbor")).write_bytes(cbor.encode(
            [plan.identity,tag,bytes(keep),certificate["potentials"]]))
        result=dict(paid=sum(keep),linear_lower=lower,unfolded_prior=original,unfolded_selected=charged,
                    raw_words=len(chosen[2]),post_words=len(chosen[1]),map_words=len(chosen[0]),
                    proved_work=missing_counts(periods,keep,len(dates)),solver_cpu=elapsed,
                    map_and_post_bank=paid_bank)
        count,anchors=snapshot_cache(periods,budgets,tie_weights=weights)
        smask=snapshot_bits(periods,anchors)
        require(count==sum(smask)==whole["profiles"][tag]["snap_words"],"weighted comparator lost snapshot optimality")
        snapshot=parts(smask)
        shape=unfolded_work(plan,post,raw,snapshot,md,post.demand,rd)
        result["snapshot_priced"]=dict(paid=count,dates=anchors,unfolded=shape,
                                       forced_misses=sum(w for w,k in zip(weights,smask,strict=True) if not k),
                                       proved_work=missing_counts(periods,smask,len(dates)),
                                       map_and_post_bank=store(smask,"priced-snapshots",snapshot))
        literal,lc=maximize_retained(literal_periods,budgets,literal_prices)
        internal=bytearray(not flag for flag in terminal)
        for i,present in zip(literal_indices,literal,strict=True):
            internal[i]=present
        internal_items=parts(internal)
        result["keep_internal"]=dict(paid=sum(internal),optional_terminals=lc["retained_count"],
                                    unfolded=unfolded_work(plan,post,raw,internal_items,md,post.demand,rd),
                                    proved_work=missing_counts(periods,internal,len(dates)),
                                    map_and_post_bank=store(internal,"internal",internal_items))
        report["profiles"][tag]=result
    (dest/"priced-queries.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,[(tag,v["linear_lower"],sum(v["unfolded_selected"]),sum(v["unfolded_prior"]))
                for tag,v in report["profiles"].items()],flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=NAMES)
    run(cli.parse_args().case)
