"""Verify all real original RFC epochs and proof bytes, with distinct-term restoration and strong perfect controls."""

from hashlib import sha256
from pathlib import Path
from statistics import median
from time import process_time
from types import SimpleNamespace
import json
import sys

from check_causal_native_archive import authority
from check_shared_window_genesis import config
from check_version_page_service import load
from external_prefix_caps import encode,decode
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import Store,AllPerfect,write
from rfc_catalog_query import inclusion_path,consistency_path,verify_inclusion,verify_consistency
from shared_window_genesis_head import roots_and_cover
from vindex_cold_windows import authenticate_raw
from ct_cold_disclosure import TreeHash


AREA=Path("tmp/raw-rfc-lifetime-2026-11-25")
RAW=Path("tmp/ordered-catalog-splice-2026-11-25")


def checked_context(original,packet,note):
    tag,dates,pins,auth,frontier=decode(packet)
    require(tag==b"RRawCtx1" and dates==sorted(set(dates)) and len(dates)==len(pins) and
            len(frontier)%32==0 and all(len(v)==32 for v in pins),"bad original root calendar")
    words=iter(frontier[i:i+32] for i in range(0,len(frontier),32))
    known=dict(zip(dates,pins,strict=True))
    def fill(a,w):
        d=next(words,None);require(d is not None,"missing original calendar frontier");return d
    native,joins=roots_and_cover(SimpleNamespace(n=0),dates,fill,known)
    require(next(words,None) is None and all(native[n]==r for n,r in known.items()),"unrelated original prefix")
    size=authenticate_raw(original,dates[-1],pins[-1],auth,note)
    return size,joins


def context(case,p,raw,expected,out):
    original="go" if case.startswith("go") else case
    sig,*_=authority(case,p.dates)
    _,_,_,_,_,note=config("go" if original=="go" else "sabre")
    proof=[]
    def give(a,w):
        v=raw.at(a+w).subroot(a,w);proof.append(v);return v
    known=dict(zip(p.dates,p.roots,strict=True))
    calculated,_=roots_and_cover(SimpleNamespace(n=0),p.dates,give,known)
    require(all(calculated[k]==v for k,v in known.items()),"different original retained raw heads")
    record=[b"RRawCtx1",p.dates,p.roots,sig,b"".join(proof)]
    wire=encode(record)
    size,joins=checked_context(original,wire,note)
    require(size==expected,"different external original signed size")
    broken=decode(wire);broken[2][0]=bytes(32)
    try:checked_context(original,encode(broken),note)
    except (ValueError,AssertionError):pass
    else:raise ValueError("accepted changed actual historical root")
    (out/"original-calendar.cbor").write_bytes(wire)
    return dict(actual_signed_size=size,signature_and_external_consistency_cbor=len(encode(sig)),
                shared_internal_link_words=len(proof),standalone_context_bytes=len(wire),
                calendar_words=len(p.roots),distinct_calendar_words=len(p.pin_ids),internal_rfc_joins=joins)


def stats(rows,key):
    a=sorted(v.get(key,0) for v in rows)
    return dict(sum=sum(a),median=median(a),p95=a[95*(len(a)-1)//100],maximum=a[-1])


def physical(db,plan,reference,inputs,missing,samples,*,at_epochs=None,query_limits=None):
    jobs=[];complete=[];identity=sha256()
    for i,(n,pin) in enumerate(zip(plan.dates,plan.roots,strict=True)):
        if at_epochs is not None and i not in at_epochs:continue
        cut=db.cut(i);source=reference.at(n)
        require(cut.root==source.root==pin,"wrong original on-disk root")
        for p in sorted({0,n//2,n-1,(i*2654435761+927)%n}):
            db.reset()
            value=db.raw.row(p)
            actual=inclusion_path(cut,p)
            require(value==inputs[p] and actual==inclusion_path(source,p),"different stock raw inclusion wire")
            verify_inclusion(n,p,TreeHash.leaf(value),pin,actual)
            costs=db.cost();diff=costs.get("join_hashes",0)+costs.get("leaf_hashes",0)
            require(diff<=missing[i],"real original point query exceeded the full restore promise")
            if query_limits:require(diff<=query_limits(i,"inclusion"),"excessive raw point reconstruction")
            jobs.append(dict(kind="inclusion",hashes=diff,**costs))
            identity.update(encode([0,n,p,value,actual]))
        for first in sorted({0,1,n//2,n-1,n,plan.dates[i-1] if i else 0}):
            db.reset()
            actual=consistency_path(cut,first)
            require(actual==consistency_path(source,first),"different stock raw consistency wire")
            verify_consistency(first,n,reference.at(first).root,pin,actual)
            cost=db.cost();diff=cost.get("join_hashes",0)+cost.get("leaf_hashes",0)
            require(diff<=missing[i],"real original consistency proof exceeded the native budget")
            if query_limits:require(diff<=query_limits(i,"consistency"),"excessive raw consistency reconstruction")
            jobs.append(dict(kind="consistency",hashes=diff,**cost))
            identity.update(encode([1,n,first,actual]))
        if i in samples:
            db.reset();begin=process_time()
            require(cut.restore()==pin,"wrong full restoration")
            cost=db.cost();actual=cost.get("leaf_hashes",0)+cost.get("join_hashes",0)
            require(actual==missing[i],"physical restore disagrees with original term count")
            if isinstance(db,Store):
                require(all(h==plan.values[k] for k,h in db.memo.items()),"incorrect rebuilt raw native value")
            complete.append(dict(epoch=i,size=n,hashes=actual,cpu_s=process_time()-begin,**cost))
    summary={}
    for role in ("inclusion","consistency"):
        paid=[r for r in jobs if r["kind"]==role]
        summary[role]=dict(requests=len(paid),**{k:stats(paid,k) for k in
                    ("hashes","leaf_hashes","sha_blocks","word_file_pages","raw_source_pages","raw_source_bytes_read","raw_leaf_payload_bytes")})
    return dict(normal_entry_points=summary,sampled_whole_snapshots=complete,serialized_proofs_sha256=identity.hexdigest())


def certificate(plan,selected,prices,budgets):
    union=set()
    if prices:
        n=plan.dates[max(prices)]
        union.update(plan.canon[:2*n-n.bit_count()])
        for i in prices:
            a=plan.perfect_count+plan.spine_starts[i];b=plan.perfect_count+plan.spine_starts[i+1]
            union.update(plan.canon[a:b])
    lower=len(union-plan.pin_ids)-sum(budgets[i] for i in prices)
    require(lower==len(selected),"independent physical-coordinate dual certificate mismatch")
    return dict(original_epoch_certificate=list(prices),lower=lower)


def run(case):
    out=AREA/case;out.mkdir(exist_ok=True,parents=True)
    _,dates,rows,raw,_,signed,_=load(case)
    before=process_time();p=RawPlan(rows,dates);planning=process_time()-before
    require(p.roots==[raw.at(t).root for t in dates],"original raw replay disagrees with a real calendar root")
    ctx=context(case,p,raw,signed,out)
    complete=p.active_counts();peak=[sum(1 for h in range(n.bit_length()) if n&(1<<h))-1 for n in dates]
    active_spine=p.active_counts({v for ids in p.perfect_groups.values() for v in ids})
    require(all(x<=max(0,y-1) for x,y in zip(active_spine,peak,strict=True)),"not on genuine RFC right edge")
    E=len(dates);raw_path=RAW/case
    rawcost={k:(raw_path/("raw."+k)).stat().st_size for k in ("frames","offsets","perfect")}
    report=dict(case=case,raw_count=p.n,epochs=E,geometry_cpu_s=planning,external=ctx,raw_file_bytes=rawcost,
                perfect_coordinates=p.perfect_count,proper_perfect_coordinates=p.n-p.n.bit_count(),nonperfect_coordinates=len(p.canon)-p.perfect_count,
                unique_words=len(set(p.canon)),nonconvex_unpinned=sum(a is None and i not in p.pin_ids
                  for i,h,a,b,rs in p.native_terms()),max_uncached_nonperfect=max(active_spine),
                active_unique_range=[min(complete),max(complete)],plans={})
    samples={0,E//2,E-1}
    # All original epochs are served by both point and consistency interfaces. The
    # full O(n) materialization is also physically checked at representative epochs.
    dense=AllPerfect(raw_path,dates,p.roots)
    try:report["stock_all_perfect"]=physical(dense,p,raw,rows,active_spine,samples)
    finally:dense.close()
    report["stock_all_perfect"].update(directory_file_bytes=rawcost["perfect"],
        with_raw_and_authenticated_calendar=rawcost["perfect"]+rawcost["frames"]+rawcost["offsets"]+ctx["standalone_context_bytes"])
    goals={str(v):[v]*E for v in (0,4,16,64,256,1024)}
    goals["spine_budget"]=active_spine
    goals["asymmetric"]=[0 if i%17==0 else 241+i%23 for i in range(E)]
    solutions={}
    for name,budgets in goals.items():
        start=process_time();sol=p.solve(budgets,method="flow");dt=process_time()-start
        cert=certificate(p,sol.kept,sol.certificate,budgets)
        report["plans"][name]=dict(saved_words=len(sol.kept),native_tree_edges=sol.tree_edges,
                  augmentations=sol.augmentations,solver_cpu_s=dt,maximum_actual_missing=max(sol.missing),**cert)
        if name in ("16","1024"):solutions[name]=(sol.kept,sol.missing)
    keep_perfect=frozenset(i for ids in p.perfect_groups.values() for i in ids)
    solutions["unique_all_perfect"]=keep_perfect,active_spine
    for policy,(kept,missing) in solutions.items():
        path=out/(policy+".cache")
        disk=write(p,kept,path)
        native=Store(raw_path,path,dates,p.roots)
        try:
            response=physical(native,p,raw,rows,missing,samples)
            require(response["serialized_proofs_sha256"]==report["stock_all_perfect"]["serialized_proofs_sha256"],
                    "unmatched dense/sparse original proof cohort")
            disk.update(preloaded_index_integers=sum(len(x.list or ()) for x in (native.keep,native.alias)),
                        preloaded_calendar_roots=len(native.held),preloaded_calendar_sizes=len(dates),
                        with_raw_and_authenticated_calendar=path.stat().st_size+rawcost["frames"]+
                        rawcost["offsets"]+ctx["standalone_context_bytes"],**response)
        finally:native.close()
        report["plans"].setdefault(policy,{})["physical"]=disk
        print(case,policy,len(kept),disk["file_bytes"],"old roots",E,flush=True)
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
