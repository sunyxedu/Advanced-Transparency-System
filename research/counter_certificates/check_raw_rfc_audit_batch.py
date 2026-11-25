"""Interleaved end-to-end original proof batches with one raw body table, normal RFC paths and original signed pins."""

from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from random import Random
from statistics import median
from time import process_time_ns
import argparse
import json
import os

import zstandard
from check_raw_rfc_lifetime_service import AREA as HIST,RAW,checked_context
from check_shared_window_genesis import config
from check_version_page_service import load
from ct_cold_disclosure import TreeHash,visit
from external_prefix_caps import encode,decode
from packed_digit_runs import require
from raw_rfc_lifetime_store import Store,AllPerfect
from raw_rfc_audit_batch import (serve,frontier,ordinary_cells,check_compact,verify_shared,verify_originals,claimed_work)
from rfc_catalog_query import inclusion_path


AREA=Path("tmp/raw-rfc-same-head-batches-2026-11-25")
FORMS=("compact","ordinary","coordinates")
TAGS={"compact":b"RFbatch1","ordinary":b"RFbatch2","coordinates":b"RFbatch3"}
ZIP=zstandard.ZstdCompressor(level=3)


def questions(dates):
    last=len(dates)-1
    early=next(i for i,n in enumerate(dates) if n>=min(4096,dates[-1]))
    r=min(4096,max(1,dates[early]//8))
    def scatter(i,count,seed):
        rng=Random(seed)
        return sorted(rng.sample(range(dates[i]),min(count,dates[i])))
    return [("older-dense",early,scatter(early,r,2461)),("older-sparse",last//2,scatter(last//2,32,2462)),
            ("terminal-scattered",last,scatter(last,256,2463)),
            ("terminal-dense-range",last,list(range(max(0,dates[-1]-512),dates[-1])))]


def ref_data(reference,rows,qs):
    ordinary=[inclusion_path(reference,p) for p in qs]
    compact=[]
    def hidden(a,w):
        h=reference.subroot(a,w);compact.append(h);return h
    canonical=visit(reference.n,[(p,p+1) for p in qs],hidden,
                    lambda p:TreeHash.leaf(rows[p]),TreeHash.join)
    require(canonical==reference.root,"different true original source root")
    all_pairs=ordinary_cells(reference.n,qs)
    distinct=dict.fromkeys(key for branch in all_pairs for key in branch)
    return ([rows[p] for p in qs],ordinary,
            {"compact":b"".join(compact),"ordinary":b"".join(h for a in ordinary for h in a),
             "coordinates":b"".join(reference.subroot(a,w) for a,w in distinct)})


def reader(n,root,positions,blob,mode,want,paths):
    start=process_time_ns()
    tag,bodies,words=decode(blob)
    require(tag==TAGS[mode],"wrong original audit batch")
    parsed=process_time_ns()
    if mode=="compact":
        certified,forks=check_compact(n,root,positions,bodies,words)
    else:
        certified,forks=verify_shared(n,root,positions,bodies,words,distinct=mode=="coordinates")
    verified=process_time_ns()
    expanded=certified.ordinary(positions)
    produced=process_time_ns()
    require(bodies==want and expanded==paths,"different ordinary proof or raw body at receiver")
    result=dict(decode_cpu_ns=parsed-start,shared_verify_cpu_ns=verified-parsed,
                expand_original_paths_cpu_ns=produced-verified,
                native_verifier_leaf_hashes=len(bodies),native_verifier_join_hashes=forks)
    if mode=="ordinary":
        before=process_time_ns();flat=verify_originals(n,root,positions,bodies,words)
        duration=process_time_ns()-before
        require(flat==paths,"not the original separate paths")
        result.update(independent_standard_verify_cpu_ns=duration,
                      independent_standard_join_hashes=sum(map(len,paths)))
    return result


def run(case,repeats):
    _,dates,rows,raw,_,signed,_=load(case)
    source=HIST/case;dest=AREA/case;dest.mkdir(exist_ok=True,parents=True)
    context=(source/"original-calendar.cbor").read_bytes()
    _,stored_dates,pins,_,_=decode(context)
    require(stored_dates==list(dates),"different original batch calendar")
    origin="go" if case.startswith("go") else case
    _,_,_,_,_,note=config("go" if origin=="go" else "sabre")
    require(checked_context(origin,context,note)[0]==signed,"wrong installed real external signer")
    levels=json.loads((source/"n-over-log-n.json").read_bytes())
    w=levels["width"]
    schemes=["exact",f"full-from-{w}",f"full-from-{w//2}","stock-all-perfect"]
    require(levels["omitted_at_or_above_threshold"]==0,"measured archive needs the fallback high-word correction")
    history=json.loads((source/"report.json").read_bytes())
    out={};qset=questions(dates)
    with ExitStack() as st:
        readers={s:Store(RAW/case,source/("scaled-"+s+".cache"),dates,pins) for s in schemes[:-1]}
        readers[schemes[-1]]=AllPerfect(RAW/case,dates,pins,mapped=True)
        for db in readers.values():st.callback(db.close)
        for ci,(name,e,qs) in enumerate(qset):
            n=dates[e];root=pins[e]
            originals,paths,expected=ref_data(raw.at(n),rows,qs)
            report={};wires={mode:encode([TAGS[mode],originals,expected[mode]]) for mode in FORMS}
            for form,wire in wires.items():
                timing=reader(n,root,qs,wire,form,originals,paths)
                t0=process_time_ns();zip_wire=ZIP.compress(wire);zip_cpu=process_time_ns()-t0
                report[form]=dict(proof_words=len(expected[form])//32,raw_and_proof_wire_bytes=len(wire),
                                  zstd3_bytes=len(zip_wire),zstd3_cpu_ns=zip_cpu,
                                  proof_sha256=sha256(expected[form]).hexdigest(),wire_sha256=sha256(wire).hexdigest(),**timing)
                if name=="older-sparse":(dest/(form+".wire")).write_bytes(wire)
            if name=="older-sparse":(dest/"old-request.cbor").write_bytes(encode([n,root,qs]))
            f=report["compact"]["proof_words"]
            require(report["coordinates"]["proof_words"]==f+2*(len(qs)-1) and
                    report["compact"]["native_verifier_join_hashes"]==f+len(qs)-1,
                    "incorrect shared-coordinate word/verification identities")
            native={}
            for s in schemes:native[s]={}
            for repeat in range(repeats):
                order=schemes[(ci+repeat)%len(schemes):]+schemes[:(ci+repeat)%len(schemes)]
                modes=FORMS[repeat%len(FORMS):]+FORMS[:repeat%len(FORMS)]
                for s in order:
                    db=readers[s]
                    width=1 if s=="stock-all-perfect" else w if s=="exact" else int(s.rsplit("-",1)[1])
                    max_leaves,max_spine=claimed_work(n,qs,width)
                    for form in modes:
                        db.reset();start=process_time_ns()
                        cut=db.cut(e)
                        bodies=[db.raw.row(p) for p in qs]
                        # Reuse each fetched output body if a genuine standard path needs its leaf hash.
                        db.raw.provided=dict(zip(qs,bodies,strict=True))
                        hashes=serve(cut,qs,form);served=process_time_ns()
                        packet=encode([TAGS[form],bodies,hashes]);clock=process_time_ns()
                        require(packet==wires[form],"physical original path bytes changed")
                        stats=db.cost()
                        leaves=stats.get("leaf_hashes",0);joins=stats.get("join_hashes",0)
                        relevant=max_leaves-(len(qs) if form=="compact" else 0)
                        require(leaves<=relevant and leaves+joins<=2*relevant+max_spine,
                                "original batch exceeds its actual affected-block and output budget")
                        item=native[s].setdefault(form,dict(samples=[]))
                        item["samples"].append([served-start,clock-start])
                        workload=dict(bodies_read=len(bodies),fresh_leaf_hashes=leaves,fresh_joins=joins,
                                      total_fresh_hashes=leaves+joins,sha256_blocks=stats.get("sha_blocks",0),
                                      extra_leaf_payload_bytes=stats.get("raw_leaf_payload_bytes",0),
                                      cache_word_reads=stats.get("native_digest_reads",0),
                                      distinct_cache_pages=stats.get("word_file_pages",0),
                                      original_raw_read_bytes=stats.get("raw_source_bytes_read",0),
                                      distinct_original_raw_pages=stats.get("raw_source_pages",0),
                                      declared_width=width,affected_leaf_bound=max_leaves)
                        require(item.setdefault("measured_work",workload)==workload,"unstable instrumented native work")
            for cols in native.values():
                for obs in cols.values():
                    obs["median_generation_cpu_ns"]=median(r[0] for r in obs["samples"])
                    obs["median_including_output_cpu_ns"]=median(r[1] for r in obs["samples"])
            body_bytes=sum(map(len,originals));notice=encode([n,root,qs])
            out[name]=dict(epoch=e,size=n,r=len(qs),first=qs[0],last=qs[-1],distinct_w_blocks=len({p//w for p in qs}),
                           body_bytes=body_bytes,request_cbor_bytes=len(notice),native_formats=report,
                           prices=native,original_raw_root=root.hex())
            print(case,name,n,len(qs),[report[m]["proof_words"] for m in FORMS],
                  [native["exact"][m]["measured_work"]["total_fresh_hashes"] for m in FORMS],flush=True)
    source_files={k:levels["candidates"][k]["file_bytes"] for k in schemes[:-1]}
    source_files[schemes[-1]]=history["stock_all_perfect"]["directory_file_bytes"]
    total=dict(case=case,raw_records=dates[-1],earliest=dates[0],epochs=len(dates),external_signed_size=signed,
               independently_verified_calendar_bytes=len(context),snapshot_cap=levels["required_snapshot_budget"],
               file_bytes=source_files,storage_constraints={k:v["respects_exact_snapshot_cap"] for k,v in levels["candidates"].items()},
               original_perfect_snapshot_upper=history["max_uncached_nonperfect"],
               repeat_count=repeats,cpu_affinity=sorted(os.sched_getaffinity(0)),raw_file_bytes=history["raw_file_bytes"],panels=out)
    (dest/"report.json").write_text(json.dumps(total,indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases",nargs="+")
    parser.add_argument("--core",type=int,default=None)
    parser.add_argument("--repeats",type=int,default=3)
    args=parser.parse_args()
    require(args.repeats>=1,"need an honest CPU sample")
    if args.core is not None:os.sched_setaffinity(0,{args.core})
    for case in args.cases:run(case,args.repeats)
