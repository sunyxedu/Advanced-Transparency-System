"""Compare explicit, fixed-width and adaptive arithmetic POST archives at the original issued roots."""

from collections import defaultdict
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sys

from bench_incidence_directory import OUT as BANKS,source_batches,queries
from check_catalog_splice_source import collect,OUT as PRIOR
from check_grouped_incidence_avl import AREA
from external_prefix_caps import decode
from grouped_incidence_avl import GENESIS
from grouped_incidence_neighbors import epoch
from grouped_incidence_storage import price
from incidence_storage import MAGIC as BANK_MAGIC
from packed_digit_runs import require
from vindex_dated_storage import _Sections
from vindex_external_audit import SourceValues


def run(case,heads_only=False,all_heads_only=False):
    rows,raw,dates,_,licensed,_,_=collect(case)
    groups=source_batches(rows,licensed,dates)
    out=AREA/"neighbors"/case
    authentic=decode((out/"pins").read_bytes())
    roots=[];positions=defaultdict(list)
    p=GENESIS;old=None
    for i,batch in enumerate(groups,1):
        for key,items in batch:positions[key].extend(p for p,_ in items)
        p,old,_,_=epoch(p,batch,old=old,stage=i)
        require(p.fields()==authentic[i-1],"changed native source root")
        roots.append((p,old))
    with closing(SourceValues(PRIOR/case,existing=True)) as source:
        asks=list(queries(rows,raw,dates,licensed,source))
    other=json.loads((BANKS/case/"cache.json").read_bytes())
    result=json.loads((out/"standalone.json").read_bytes()) if heads_only or all_heads_only else {}
    variants=((2,True),(8,True),("adaptive",True)) if heads_only else (
            (None,False),(2,False),(8,False),("adaptive",False),(2,True),(8,True),("adaptive",True))
    if all_heads_only: variants=((8,"all"),("adaptive","all"))
    elif not heads_only: variants=(*variants,(8,"all"),("adaptive","all"))
    for how,materialize in variants:
        tag="explicit" if how is None else str(how)
        flavor=tag+("+all-heads" if materialize=="all" else "+heads" if materialize else "")
        ours=price(case,roots,positions,asks,out/("standalone-"+flavor+".rows"),
                   neighbors=True,posting_cache=how,standalone=True,row_heads=materialize)
        same={}
        for mode in ("fixed","frequency"):
            ref=other[mode][tag]
            require(ref["reopened_original_queries"]==ours["reopened_original_queries"] and
                    ref["verified_old_roots"]==ours["verified_old_roots"],"different protected query set")
            require(ref["sections"]["names"]==ours["sections"]["names"] and
                    ref["sections"]["offset"]==ours["sections"]["offset"] and
                    ref["sections"]["ploc"]==ours["sections"]["ploc"] and
                    ref["sections"]["pos"]==ours["sections"]["pos"],"unmatched actual name or position files")
            if how is not None:
                with closing(_Sections(BANKS/case/(mode+"-"+tag+".rows"),(BANK_MAGIC,),mapped=True)) as db:
                    start,size,*_=db.tables["post"]
                    require(sha256(db.take(start,size)).hexdigest()==ours["common_post_sha256"],
                            "not identical cached original POST material")
                require(ref["sections"]["post_base"]==ours["sections"]["post_base"],"different cache addresses")
            same[mode]=dict(directory_bytes=ref["file_bytes"],serving=ref["serving"],
                            with_shared_raw=ref["file_bytes"]+sum(ours["common_raw_files"].values()))
        result[flavor]=dict(ordered=ours,banks=same)
    (out/"standalone.json").write_text(json.dumps(result,indent=2)+"\n")
    print(case,{k:v["ordered"]["file_bytes"] for k,v in result.items()},flush=True)


if __name__=="__main__":
    for case in sys.argv[1:]:
        if not case.startswith("--"):run(case,"--heads-only" in sys.argv,"--all-heads-only" in sys.argv)
