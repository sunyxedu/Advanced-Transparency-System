"""Interleave identical historical responses on one core with fresh query work and warm file mappings."""

import argparse
from hashlib import sha256
import json
import os
from statistics import median
from time import process_time, perf_counter

from check_version_page_service import load
from check_vindex_dated_storage import AREA as FULL
from check_vindex_lifetime_cache import AREA, NAMES, RAW
from check_whole_lifetime_service import issue, questions
import external_prefix_caps as cbor
from packed_digit_runs import require
from raw_rfc_lifetime_store import AllPerfect, Store
from vindex_dated_storage import Archive
from vindex_joint_lifetime import JointReader


def run(case,core,rounds,onehash):
    os.sched_setaffinity(0,{core})
    src,dates,_,original,posts,_,_=load(case)
    sample,requests=questions(dates,posts)
    selected=set(sample[::3])|{sample[-1]}
    requests=[q for q in requests if q[0]-1 in selected]
    folder=AREA/case/"joint"
    dest=AREA/case/"whole"
    raw_dir=RAW/case
    roots=[original.at(n).root for n in dates]
    methods=["full","priced-snapshots","priced","internal"]
    if onehash:methods.append("onehash")
    dbs={}
    results={}
    try:
        for m in methods:
            if m=="full":
                dbs[m]=(Archive(FULL/NAMES[case],src,"rank",mapped=True,meter=False),AllPerfect(raw_dir,dates,roots))
            else:
                prefix="whole-quarter-"+m
                dbs[m]=(JointReader(folder,folder/"literal",prefix,mapped=True,meter=False),
                        Store(raw_dir,dest/(prefix+"-raw-bank"),dates,roots))
            results[m]=dict(cpu=[],wall=[])
        matched=set()
        for trial in range(-1,rounds):
            order=methods[trial%len(methods):]+methods[:trial%len(methods)]
            if trial%2:order.reverse()
            for m in order:
                digest=sha256()
                db,raw=dbs[m]
                cpu,wall=process_time(),perf_counter()
                for q in requests:
                    val,path,page,bodies,proof=issue(db,raw,*q)
                    window=None if page is None else [page.before,page.hits,page.after,page.hidden,page.ops]
                    wire=cbor.encode([val,path,window,bodies,proof])
                    digest.update(len(wire).to_bytes(8,"big")+wire)
                elapsed=process_time()-cpu,perf_counter()-wall
                matched.add(digest.hexdigest())
                if trial>=0:
                    results[m]["cpu"].append(elapsed[0])
                    results[m]["wall"].append(elapsed[1])
        require(len(matched)==1,"timed service produced different transferable original answers")
        for r in results.values():
            r["median_cpu"]=median(r["cpu"])
            r["median_wall"]=median(r["wall"])
        out=dict(case=case,core=core,rounds=rounds,requests=len(requests),source_dates=[dates[i] for i in sorted(selected)],
                 digest=matched.pop(),methods=results,raw_file_instrumentation="same frame/offset byte counters; warm OS file cache")
        target="mixed-onehash-timing.json" if onehash else "mixed-timing.json"
        (dest/target).write_text(json.dumps(out,indent=2)+"\n")
        print(case,[(m,round(r["median_cpu"],4)) for m,r in results.items()],flush=True)
    finally:
        for db,raw in dbs.values():
            db.close()
            raw.close()


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=NAMES)
    cli.add_argument("--core",type=int,default=min(os.sched_getaffinity(0)))
    cli.add_argument("--rounds",type=int,default=5)
    cli.add_argument("--onehash",action="store_true")
    args=cli.parse_args()
    run(args.case,args.core,args.rounds,args.onehash)
