"""Check each actual calendar's worst original point/consistency witness, including byte-level raw costs."""

from itertools import product
from pathlib import Path
import json
import sys

from check_raw_rfc_lifetime_service import AREA,RAW
from check_version_page_service import load
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import AllPerfect,Store
from raw_rfc_query_prices import Prices
from raw_rfc_query_tie import select
from rfc_catalog_query import inclusion_path,consistency_path,verify_inclusion,verify_consistency


def labels(plan):
    cap=[n//8 for n in plan.active_counts()]
    internal={i for ids in plan.perfect_groups.values() for i in ids if plan.span_size(i)>1}
    leaf=sum(len(v) for v in plan.perfect_groups.values())-len(internal)
    ordinary=plan.solve(cap);tied=select(plan,cap,ordinary)
    half=select(plan,[leaf]*len(cap))
    return {"all-perfect":{i for ids in plan.perfect_groups.values() for i in ids},
            "all-interiors":internal,"early-eighth":ordinary.kept,"query-eighth":tied.kept,
            "query-all-leaf-budget":half.kept}


def run(case):
    _,dates,rows,raw,_,_,_=load(case);p=RawPlan(rows,dates);out=AREA/case
    result={}
    for variant,kept in labels(p).items():
        actual=None
        if variant=="all-perfect":actual=AllPerfect(RAW/case,dates,p.roots)
        else:
            name={"all-interiors":"query-all-interiors","early-eighth":"prefix-eighth"}.get(variant,variant)
            actual=Store(RAW/case,out/(name+".cache"),dates,p.roots)
        info={}
        try:
            for metric in ("hashes","sha_blocks","extra_raw_bytes"):
                dp=Prices(p,kept,rows,metric)
                incl=[dp.inclusion_worst(i) for i in range(len(dates))]
                cons=[dp.consistency_worst(i) for i in range(len(dates))]
                im=max(range(len(dates)),key=lambda i:incl[i][0]);cm=max(range(len(dates)),key=lambda i:cons[i][0])
                witness_epochs=set(range(len(dates))) if variant!="early-eighth" and metric=="hashes" else {im,cm}
                for i in witness_epochs:
                    n=dates[i];cut=actual.cut(i);(ic,position),(cc,first)=incl[i],cons[i]
                    actual.reset()
                    proof=inclusion_path(cut,position)
                    verify_inclusion(n,position,raw.at(n).subroot(position,1),p.roots[i],proof)
                    require(proof==inclusion_path(raw.at(n),position),"wrong maximizing old inclusion")
                    def charge():
                        return (actual.work["leaf_hashes"]+actual.work["join_hashes"] if metric=="hashes"
                                else actual.work["sha_blocks"] if metric=="sha_blocks" else actual.work["raw_leaf_payload_bytes"])
                    require(charge()==ic,"incorrect dynamic inclusion maximum")
                    actual.reset()
                    proof=consistency_path(cut,first)
                    verify_consistency(first,n,raw.at(first).root,p.roots[i],proof)
                    require(proof==consistency_path(raw.at(n),first) and charge()==cc,"incorrect dynamic consistency maximum")
                info[metric]=dict(inclusion_max=incl[im][0],inclusion_witness=[dates[im],incl[im][1]],
                                  consistency_max=cons[cm][0],consistency_witness=[dates[cm],cons[cm][1]],
                                  native_verified_epochs=len(witness_epochs),per_epoch_inclusion=incl,per_epoch_consistency=cons)
        finally:actual.close()
        result[variant]=info
        print(case,variant,[(z,info[z]["inclusion_max"],info[z]["consistency_max"]) for z in info],flush=True)
    (out/"all-query-prices.json").write_text(json.dumps(result,indent=2)+"\n")


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
