"""Matched original publisher and historical-query controls for a single ordered incidence map."""

from collections import Counter,defaultdict
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import process_time

from bench_incidence_directory import OUT as BANKS,source_batches,queries
from check_carry_splice_source import compress
from check_catalog_splice_source import collect,OUT as PRIOR
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from grouped_incidence_avl import GENESIS
from packed_digit_runs import require
from vindex_external_audit import SourceValues
from vindex_history import verify_raw_records


AREA=Path("tmp/grouped-incidence-avl-2026-11-25")


def windows(snaps,positions,asks,rawroot,query):
    totals=Counter(); cohorts=defaultdict(Counter); gold=[]; depths=Counter()
    for e,t,k,lo,hi,last,expected,bodies,sides in asks:
        pin,root=snaps[e]
        witness,ps,depth=query.serve(pin,root,positions,t,k,lo,hi,latest=last)
        require(ps==expected and query.read(pin,t,k,lo,hi,witness,bodies,latest=last)==list(zip(ps,bodies,strict=True)),
                "old registered map changed the exact original content")
        if ps:
            verify_raw_records(t,rawroot(t),tuple(ps),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
        gold.append([len(ps),sha256(encode([ps,tuple(TreeHash.leaf(b) for b in bodies)])).digest()])
        cost=dict(queries=1,outputs=len(ps),index_only_bytes=len(witness),path_nodes=depth,
                  held_complete_bytes=len(compress([witness,bodies,sides])[0]),
                  with_no_separate_raw_frontier=len(compress([witness,bodies])[0]))
        kind="empty-range" if lo==hi else "absent" if k.startswith(b"!!") else "latest" if last else "full" if lo==0 else "suffix"
        totals.update(cost);cohorts[kind].update(cost);depths[depth]+=1
    return dict(total=dict(totals),cohorts={k:dict(v) for k,v in cohorts.items()},
                answers=sha256(encode(gold)).hexdigest(),path_depths=depths)


def run(case,physical,neighbors=False):
    if neighbors:
        import grouped_incidence_neighbor_query as query
        from grouped_incidence_neighbors import epoch
    else:
        import grouped_incidence_query as query
        from grouped_incidence_avl import epoch
    rows,raw,dates,labels,independent,policy,source=collect(case)
    frames=source_batches(rows,labels,dates);auth=source_batches(rows,independent,dates)
    require(frames==auth,"actual authorization differs from source batches")
    folder=(AREA/"neighbors"/case if neighbors else AREA/case);folder.mkdir(exist_ok=True,parents=True)
    controls=json.loads((BANKS/case/"report.json").read_bytes())
    positions=defaultdict(list);snapshots=[];stages=[];proofs=[];p=GENESIS;old=None
    for e,(batch,licensed) in enumerate(zip(frames,auth,strict=True),1):
        for k,values in batch: positions[k].extend(p for p,h in values)
        before=process_time()
        new,tree,w,work=epoch(p,batch,old=old,stage=e)
        writer=process_time()-before
        before=process_time()
        accepted,_,_,checked=epoch(p,licensed,wire=w,stage=e)
        reader=process_time()-before
        require(accepted==new and all(checked.get(k,0)==work.get(k,0) for k in
                ("post_atoms","post_joins","post_words","births","fork_hashes","row_hashes","authenticated_old_nodes")),
                "detached delta failed to preserve the original map")
        stages.append(dict(**checked,through=new.through,keys=new.keys,count=new.occurrences,touches=new.touches,
                           witness_bytes=len(w),compressed_witness=len(compress(w)[0]),publisher_cpu=writer,
                           verifier_cpu=reader,held_seal_only_bytes=len(compress([p.fields(),w])[0])))
        p,old=new,tree;snapshots.append((p,old));proofs.append(w)
    with closing(SourceValues(PRIOR/case,existing=True)) as raw_store:
        asks=list(queries(rows,raw,dates,independent,raw_store))
    search=windows(snapshots,positions,asks,lambda t:raw.at(t).root,query)
    require(search["answers"]==controls["arms"]["fixed"]["windows"]["answers"]==controls["arms"]["frequency"]["windows"]["answers"],
            "different actual permanent historical query cohort")
    aggregates=Counter()
    for s in stages:
        aggregates.update({k:v for k,v in s.items() if k not in ("through","keys","count","touches")})
    summary={k:{"windows":z["windows"]["total"],"totals":z["totals"],"archive":z.get("archive")} for k,z in controls["arms"].items()}
    report=dict(case=case,original_raw=len(rows),epochs=len(snapshots),source_authority=source,approved_mapper=policy.hex(),
                distribution=controls["distribution"],final_keys=p.keys,final_occurrences=p.occurrences,
                final_incidence=p.touches,phase_free_height=p.height,stages=stages,totals=dict(aggregates),windows=search,
                separator_free=neighbors,native_post_contract="IncAtom1 / IncPost1 with unchanged post_split and left fold",
                banks=summary)
    (folder/"updates").write_bytes(encode(proofs))
    (folder/"pins").write_bytes(encode([p.fields() for p,_ in snapshots]))
    if physical:
        from grouped_incidence_storage import price
        report["archive"]=price(case,snapshots,positions,asks,folder/"map.rows",neighbors=neighbors)
    (folder/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,p.keys,p.occurrences,aggregates["compressed_witness"],search["total"]["held_complete_bytes"],flush=True)


if __name__=="__main__":
    args=sys.argv[1:]
    for case in [x for x in args if not x.startswith("--")]:run(case,"--archive" in args,"--neighbors" in args)
