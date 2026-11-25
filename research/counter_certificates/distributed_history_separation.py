"""Witness a logarithmic storage and superlogarithmic point-time gap against arbitrary whole-snapshot calendars."""

import json
from pathlib import Path
from statistics import median
from struct import pack
from time import process_time

from bench_vindex_dated_storage import Original
from ct_cold_disclosure import TreeHash
from lifetime_cache_frontier import hit_count
from lifetime_query_chains import point_work
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import write_common, write_map
from vindex_external_audit import ExternalAudit, SourceValues, verify_lookup
from vindex_lifetime_cache import Reader, native_lifetimes, write_cache


AREA=Path("tmp/native-lifetime-minmax-2026-11-25/distributed")


def build(j):
    r=1<<j
    d=2*r*r
    epochs=r
    folder=AREA/str(j)
    folder.mkdir(parents=True,exist_ok=True)
    src=folder/"original"
    names=[format(i,f"0{2*j+1}b").encode() for i in range(d)]
    raw_roots=[]
    n=d+(epochs-1)*r
    with (folder/"raw.frames").open("wb") as stream:
        raw=SourceValues(folder)
        try:
            for p in range(n):
                k=p if p<d else ((p-d)%r)*r
                body=names[k]+b" "+pack(">Q",p)
                raw.append(stream.tell(),TreeHash.leaf(body))
                stream.write(pack(">I",len(body))+body)
                if p+1>=d and (p+1-d)%r==0:
                    raw_roots.append(raw.root())
        finally:
            raw.close()
    (folder/"raw.roots").write_bytes(b"".join(raw_roots))
    def events():
        for i,name in enumerate(names):
            yield name,1,i
            if i<r*r and i%r==0:
                for t in range(2,epochs+1):
                    yield name,t,d+(t-2)*r+i//r
    tree=ExternalAudit(src)
    try:
        tree.build(events(),epochs)
    finally:
        tree.close()
    plan=NativePlan(src)
    pins,rows,spans=native_lifetimes(plan)
    leaves=[1]*len(plan.hashes)
    for physical in range(1,len(leaves)+1):
        i=plan.id_by_old[physical]
        if i<plan.branch_rows:
            a,b=plan.pairs[i]
            leaves[i]=leaves[a]+leaves[b]
    common=write_common(plan,folder/"common")
    routes=write_map(plan,folder/"rank-derived","rank",leaf_hashes=False,proper_hashes=False)
    stable=2*d-2-(r*(j+2)-1)
    g,k=r*(j+2)-1,2*r-1
    kept=bytearray(a!=b or leaves[i]>=r for i,(a,b) in zip(rows,spans,strict=True))
    active=[0]*epochs
    for a,b in spans:
        if a==b:active[a]+=1
        else:require((a,b)==(0,epochs-1),"unexpected version in the frozen right half")
    require(active==[g]*epochs and len(rows)==stable+epochs*g and sum(kept)==stable+epochs*k,
            "the actual original tree lacks the required shard geometry")
    budget=g-k
    require(hit_count(spans,list(range(epochs)))-epochs*budget==sum(kept),"whole-history space lower bound not tight")
    paid=pins|{v for v,b in zip(rows,kept,strict=True) if b}
    costs=point_work(plan,paid)
    require(all(w==j for w,_,_,_ in costs[1:]),"unexpected worst single point on a native issued root")
    mid=epochs//2
    strongest_miss=bytearray(not (a==b==mid-1) for a,b in spans)
    uncached=pins|{v for v,b in zip(rows,strongest_miss,strict=True) if b}
    require(point_work(plan,uncached)[mid][0]==g,"other complete snapshots somehow answer the missing date")
    layer=write_cache(plan,folder/"frontier",pins,rows,kept)
    full=write_cache(plan,folder/"every",pins,rows,bytearray([1])*len(rows))
    write_cache(plan,folder/"except",pins,rows,strongest_miss)
    original=Original(src,True)
    lower=Reader(folder,src,"frontier",mapped=True,meter=False)
    missing=Reader(folder,src,"except",mapped=True,meter=False)
    try:
        tests=[]
        for t in sorted({1,mid,epochs}):
            _,_,_,v=costs[t]
            name,_=lower._leaf(v)
            for key in (names[-1],names[0],name,b"!!absent!!"):
                lower.reset()
                val,wire,ticket=lower.lookup(t,key)
                require((val,wire,ticket)==original.lookup(t,key) and lower.hash_calls<=j,"incorrect old shard point")
                verify_lookup(plan.roots[t],key,val,wire)
                tests.append((t,key,len(wire),lower.hash_calls))
        key=names[-1]
        missing.reset()
        before,wire,_=missing.lookup(mid,key)
        require(missing.hash_calls==g,"an actual cold registered point did not expose the full changed half")
        verify_lookup(plan.roots[mid],key,before,wire)
        reps=16
        times={"frontier":[],"except":[]}
        for rep in range(5):
            order=(("frontier",lower),("except",missing))
            for method,reader in (order if rep%2==0 else reversed(order)):
                start=process_time()
                for _ in range(reps):
                    reader.reset()
                    require(reader.lookup(mid,key)[:2]==(before,wire),"timed original wire differs")
                times[method].append((process_time()-start)/reps)
    finally:
        lower.close()
        missing.close()
        original.close()
    shared=sum(common.values())+sum(routes.values())+sum((src/k).stat().st_size for k in ("keys","positions","perfect"))
    raw=sum((folder/("raw."+k)).stat().st_size for k in ("roots","frames","offsets","perfect"))
    return dict(j=j,registered=d,shards=r,epochs=epochs,records=n,paid_fixed=stable,unique_each_cut=g,
                retained_each_cut=k,root_pins=len(pins),full_round_budget=budget,optimal_paid=sum(kept),snap_paid=len(rows),
                worst_point=j,missed_date_worst=g,verified_proof_examples=len(tests),cold_half_proof_bytes=len(wire),
                paired_cpu_per_point={m:median(run) for m,run in times.items()},trials=times,
                archive_raw_and_index_bytes=dict(frontier=raw+shared+sum(layer.values()),all_snapshots=raw+shared+sum(full.values())))


if __name__=="__main__":
    data=[]
    for j in range(2,9):
        result=build(j)
        data.append(result)
        (AREA/"frontier.json").write_text(json.dumps(data,indent=2)+"\n")
        print(j,result["records"],result["optimal_paid"],result["snap_paid"],result["worst_point"],
              result["missed_date_worst"],flush=True)
