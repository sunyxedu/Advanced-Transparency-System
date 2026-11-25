"""Measure the exact arithmetic cache and a meaningful storage/recomputation trade, using only genuine RFC bytes."""

import json
import sys
from time import process_time

from check_raw_rfc_lifetime_service import AREA,RAW,certificate,physical
from check_version_page_service import load
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import AllPerfect,Store,write_prefix


def run(case):
    _,dates,records,raw,_,_,_=load(case)
    p=RawPlan(records,dates);out=AREA/case
    assert all(i==x for i,x in enumerate(p.canon))
    prior=json.loads((out/"report.json").read_bytes())
    active=p.active_counts()
    E=len(dates);rawpath=RAW/case
    subsets={0,E//2,E-1};spaced={i*(E-1)//7 for i in range(8)}|subsets
    retained={i for ids in p.perfect_groups.values() for i in ids}
    spine=p.active_counts(retained)
    real=AllPerfect(rawpath,dates,p.roots)
    try:dense=physical(real,p,raw,records,spine,subsets,at_epochs=spaced)
    finally:real.close()
    report={"date_subset_for_large_cap":sorted(spaced),"matched_dense_subset":dense}
    for label,budgets in [("16",[16]*E),("1024",[1024]*E),
                          ("eighth",[a//8 for a in active]),("asymmetric",[0 if i%17==0 else 241+i%23 for i in range(E)]),
                          ("all-perfect",None)]:
        if budgets is not None:
            started=process_time();chosen=p.solve(budgets,method="singleton");fast=process_time()-started
            before=process_time();flow=p.solve(budgets,method="flow");slow=process_time()-before
            require(len(chosen.kept)==len(flow.kept),"arithmetic and general raw optima differ")
            meta=dict(**certificate(p,chosen.kept,chosen.certificate,budgets),general_cpu_s=slow,
                      closed_form_cpu_s=fast,flow_augmentations=flow.augmentations,
                      distinct_support_edges=flow.tree_edges,maximum_promised=max(budgets),
                      minimum_public_cap=min(budgets))
            kept,missing=chosen.kept,chosen.missing
        else:meta={};kept,missing=retained,spine
        path=out/("prefix-"+label+".cache")
        metrics=write_prefix(p,kept,path)
        store=Store(rawpath,path,dates,p.roots)
        limited=label in ("eighth","asymmetric")
        try:served=physical(store,p,raw,records,missing,subsets,at_epochs=spaced if limited else None)
        finally:store.close()
        oracle=dense if limited else prior["stock_all_perfect"]
        require(oracle["serialized_proofs_sha256"]==served["serialized_proofs_sha256"],"uncached wire comparison failed")
        raw_bytes=prior["raw_file_bytes"]["frames"]+prior["raw_file_bytes"]["offsets"]
        ctx=prior["external"]["standalone_context_bytes"]
        report[label]=dict(**metrics,**meta,**served,with_raw_and_authenticated_calendar=metrics["file_bytes"]+raw_bytes+ctx,
                           supplied_raw_and_offsets=raw_bytes,context_bytes=ctx,
                           full_native_words_not_stored_max=max(missing))
        print(case,label,metrics["file_bytes"],len(kept),max(missing),flush=True)
    (out/"arithmetic.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
