"""Price a true raw O(N/log N)-word regime and the ordinary complete geometric-level controls."""

import json
import sys
from pathlib import Path

from check_raw_rfc_lifetime_service import AREA,RAW,certificate,physical
from check_version_page_service import load
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import Store,write_levels
from raw_rfc_query_prices import Prices
from raw_rfc_query_tie import level_frontier,select
from rfc_catalog_query import inclusion_path,consistency_path,verify_inclusion,verify_consistency


def run(case):
    _,dates,rows,raw,_,_,_=load(case);p=RawPlan(rows,dates);out=AREA/case
    E=len(dates);active=p.active_counts();U=p.n.bit_length()
    target=max(1,p.n//max(1,(p.n-1).bit_length()))
    B=max(active)-target;budgets=[B]*E
    old=p.solve(budgets);solution=level_frontier(p,budgets,old)
    require(len(solution.kept)==target and all(i<p.perfect_count for i in solution.kept),"different targeted storage")
    denominator=target+1
    rounded=(2*p.n+denominator-1)//denominator
    width=1<<max(1,(rounded-1).bit_length())
    for h in range(1,U+1):
        alt=select(p,budgets,old,cheap_width=1<<h)
        require(sum(solution.omitted_per_height[h:])==alt.expensive_omitted,"not simultaneously optimal for each high tier")
    high=sum(solution.omitted_per_height[width.bit_length()-1:])
    require(high<=max(solution.missing_nonperfect),"wrong uniform high-level bound")
    candidates={"exact":solution.kept}
    for w in (width,width//2):
        candidates["full-from-"+str(w)]={i for ids in p.perfect_groups.values() for i in ids if p.span_size(i)>=w}
    previous=json.loads((out/"arithmetic.json").read_bytes())
    ctx=json.loads((out/"report.json").read_bytes());rawbytes=ctx["raw_file_bytes"]["frames"]+ctx["raw_file_bytes"]["offsets"]
    selected=set(previous["date_subset_for_large_cap"]);sample={0,E//2,E-1}
    summary={}
    for mode,kept in candidates.items():
        file=out/("scaled-"+mode+".cache");archive=write_levels(p,kept,file)
        missing=p.active_counts(kept)
        stored=Store(RAW/case,file,dates,p.roots)
        try:
            queries=physical(stored,p,raw,rows,missing,sample,at_epochs=selected)
            require(queries["serialized_proofs_sha256"]==previous["matched_dense_subset"]["serialized_proofs_sha256"],
                    "different physical original proof bytes")
            metrics={}
            for metric in ("hashes","sha_blocks","extra_raw_bytes"):
                dp=Prices(p,kept,rows,metric)
                inc=[dp.inclusion_worst(e) for e in range(E)];con=[dp.consistency_worst(e) for e in range(E)]
                im=max(range(E),key=lambda i:inc[i][0]);cm=max(range(E),key=lambda i:con[i][0])
                for e in {im,cm}:
                    n=dates[e];cut=stored.cut(e)
                    for role,(goal,x) in [("inclusion",inc[e]),("consistency",con[e])]:
                        stored.reset()
                        if role=="inclusion":
                            proof=inclusion_path(cut,x)
                            verify_inclusion(n,x,raw.at(n).subroot(x,1),p.roots[e],proof)
                        else:
                            proof=consistency_path(cut,x)
                            verify_consistency(x,n,raw.at(x).root,p.roots[e],proof)
                        value=(stored.work["leaf_hashes"]+stored.work["join_hashes"] if metric=="hashes"
                               else stored.work["sha_blocks"] if metric=="sha_blocks" else stored.work["raw_leaf_payload_bytes"])
                        require(value==goal,"different measured maximum")
                metrics[metric]=dict(inclusion=inc[im][0],consistency=con[cm][0],
                                     inclusion_witness=[dates[im],inc[im][1]],consistency_witness=[dates[cm],con[cm][1]])
            if mode=="exact":
                require(max(metrics["hashes"][k] for k in ("inclusion","consistency"))<=8*width+4*U+3,
                        "uniform geometric raw query bound failed")
        finally:stored.close()
        summary[mode]=dict(**archive,physical=queries,all_queries=metrics,full_snapshots_max=max(missing),
                           respects_exact_snapshot_cap=max(missing)<=B,
                           total_bytes_including_actual_original_raw=archive["file_bytes"]+rawbytes+ctx["external"]["standalone_context_bytes"])
        print(case,mode,len(kept),archive["file_bytes"],max(missing),metrics["hashes"],flush=True)
    result=dict(case=case,N=p.n,target=target,required_snapshot_budget=B,width=width,omitted_at_or_above_threshold=high,
                native_parent_and_calendar=certificate(p,solution.kept,old.certificate,budgets),candidates=summary)
    (out/"logspace-queries.json").write_text(json.dumps(result,indent=2)+"\n")


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
