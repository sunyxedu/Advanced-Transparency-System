"""Combine actual raw, posting and directory bytes on one clock and certify the original corpus storage frontier."""

import argparse
import json
from time import process_time

import external_prefix_caps as cbor
from check_version_page_service import load
from check_vindex_lifetime_cache import AREA, prices
from lifetime_cache_frontier import missing_counts
from packed_digit_runs import require
from posting_lifetime_plan import PostingPlan
from raw_rfc_lifetimes import RawPlan
from vindex_dated_plan import NativePlan
from vindex_joint_lifetime import write_posting_cache
from vindex_lifetime_cache import native_lifetimes, write_cache


def joined_runs(spans):
    out=[]
    for a,b in sorted(spans):
        if out and a<=out[-1][1]+1:
            out[-1]=(out[-1][0],max(b,out[-1][1]))
        else:
            out.append((a,b))
    return out


def run(case):
    directory=AREA/case
    folder=directory/"joint"
    dest=directory/"whole"
    dest.mkdir(exist_ok=True)
    src,dates,raw_rows,raw_tree,_,signed_size,roots=load(case)
    plan=NativePlan(src)
    pins,rows,maps=native_lifetimes(plan)
    post=PostingPlan(plan)
    raw=RawPlan(raw_rows,dates)
    require(plan.roots==roots and raw.roots==[raw_tree.at(n).root for n in dates],"different original pins")
    all_pins={plan.hashes[i] for i in pins}|{raw.values[i] for i in raw.pin_ids}
    position={}
    periods=[]
    repeats={}
    cross=0
    def add(h,spans):
        nonlocal cross
        if h in all_pins:
            return -1
        v=position.get(h)
        if v is None:
            v=position[h]=len(periods)
            periods.append(spans[0])
            if len(spans)>1:repeats[v]=list(spans)
        else:
            cross+=1
            if v not in repeats:repeats[v]=[periods[v]]
            repeats[v].extend(spans)
        return v
    map_ids=[add(plan.hashes[i],[period]) for i,period in zip(rows,maps,strict=True)]
    post_ids=[add(h,[period]) for h,period in zip(post.hashes,post.periods,strict=True)]
    raw_ids={i:add(h,runs) for i,h,_,_,runs in raw.native_terms()}
    distinct_all=set(plan.hashes)
    distinct_all.update(post.hashes)
    distinct_all.update(raw.values[i] for i in raw_ids)
    all_cross=len(plan.hashes)+len(post.hashes)+len(raw_ids)-len(distinct_all)
    for v,spans in repeats.items():
        union=joined_runs(spans)
        require(len(union)==1,"use the two-family rounding or a genuine nonconvex optimizer for this input")
        periods[v]=union[0]
    active=missing_counts(periods,bytearray(len(periods)),len(dates))
    summary=dict(records=dates[-1],epochs=len(dates),external_signed_size=signed_size,
                 eligible_words=len(periods),fixed_distinct=len(all_pins),cross_aliases=all_cross,unpinned_cross_aliases=cross,
                 distinct_raw=len(raw_ids),distinct_posting=len(post_ids),distinct_map=len(plan.hashes),
                 active_range=[min(active),max(active)],profiles={})
    for tag,budgets in (("64",[64]*len(dates)),("quarter",[v//4 for v in active])):
        begin=process_time()
        result,selected,snapshots=prices(periods,budgets)
        result["all_planning_cpu"]=process_time()-begin
        result["certificate_raw_sizes"]=[dates[t] for t in result["certificate_dates"]]
        for strategy,flags in (("selected",selected),("snapshots",snapshots)):
            prefix="whole-"+tag+"-"+strategy
            mask=lambda ids:bytearray(v<0 or flags[v] for v in ids)
            dm,pm=mask(map_ids),mask(post_ids)
            raw_kept=[i for i,v in raw_ids.items() if v<0 or flags[v]]
            md=write_cache(plan,folder/prefix,pins,rows,dm)
            pd=write_posting_cache(plan,post,folder/(prefix+"-posts"),pm)
            (dest/(prefix+"-raw-ids")).write_bytes(cbor.encode(raw_kept))
            counts=missing_counts(periods,flags,len(dates))
            split=(missing_counts(maps,dm,len(dates)),missing_counts(post.periods,pm,len(dates)),raw.active_counts(raw_kept))
            if cross==0:
                require([sum(x) for x in zip(*split,strict=True)]==counts,"separate native executions differ from joint bill")
            result[strategy]=dict(map_words=sum(dm)+len(pins),post_words=sum(pm),raw_words=len(raw_kept),
                                  proved_work=counts,raw_missing=split[2],
                                  map_and_post_bank=sum(md.values())+sum(pd.values()))
        summary["profiles"][tag]=result
    (dest/"frontier.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(case,[(k,r["digest_words"],r["snap_words"]) for k,r in summary["profiles"].items()],cross,flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=("sabre","argon","go49152","go"))
    run(cli.parse_args().case)
