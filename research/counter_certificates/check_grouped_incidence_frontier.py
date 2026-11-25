"""Price conditioned native queries and enforce matched POST material and work budgets across all physical archives."""

from collections import Counter,defaultdict
from contextlib import closing
from hashlib import sha256
import json
import sys

from bench_incidence_directory import OUT as BANKS,queries
from check_catalog_splice_source import collect,OUT as PRIOR
from check_carry_splice_source import compress
from check_grouped_incidence_avl import AREA
from external_prefix_caps import encode,decode
from grouped_incidence_codec import pack
from grouped_incidence_neighbor_query import serve,read
from grouped_incidence_storage import MAGIC,Store
from incidence_storage import MAGIC as BANK_MAGIC
from packed_digit_runs import require
from vindex_dated_storage import _Sections
from vindex_external_audit import SourceValues


def column(db,name):
    start,width,*meta=db.tables[name]
    return meta,db.take(start,width)


def measure(case):
    out=AREA/"neighbors"/case
    stand=json.loads((out/"standalone.json").read_bytes())
    physical=json.loads((out/"report.json").read_bytes())
    held=decode((out/"pins").read_bytes())
    identity=sha256(encode([MAGIC,case,True,held])).digest()
    for tag,data in stand.items():
        lookup=tag.split("+")[0]
        with closing(_Sections(out/("standalone-"+tag+".rows"),(MAGIC,),mapped=True)) as ours:
            for mode in ("fixed","frequency"):
                with closing(_Sections(BANKS/case/(mode+"-"+lookup+".rows"),(BANK_MAGIC,),mapped=True)) as ref:
                    fields=["names","offset","ploc","pos"]
                    if lookup!="explicit":fields.extend(["post_base","post"])
                    for field in fields:require(column(ours,field)==column(ref,field),"different literal or native POST column")
    bounds={}
    for tag in ("2","8","adaptive"):
        bounds[tag]={}
        for mode,c in stand[tag]["banks"].items():
            def vector(s):return [s[x] for x in ("fresh_posting_joins","peak_fresh_posting_joins","lookup_raw_leaf_reads")]
            limits=vector(c["serving"])
            candidates=[(d["ordered"]["file_bytes"],k,vector(d["ordered"]["serving"])) for k,d in stand.items()
                        if k!="explicit" and all(x<=y for x,y in zip(vector(d["ordered"]["serving"]),limits))]
            if candidates:
                amt,k,work=min(candidates)
                bounds[tag][mode]=dict(grouped_bytes=amt,grouped_policy=k,grouped_work=work,
                                       bank_bytes=c["directory_bytes"],bank_work=limits)
    rows,raw,dates,_,approved,_,_=collect(case)
    db=Store(case,out/"standalone-8.rows",identity)
    totals=Counter();cohorts=defaultdict(Counter);answers=[]
    try:
        with closing(SourceValues(PRIOR/case,existing=True)) as contents:
            for e,t,k,lo,hi,last,hits,bodies,sides in queries(rows,raw,dates,approved,contents):
                pin,v=db.snapshot(e)
                std,ps,_=serve(pin,v,db,t,k,lo,hi,latest=last)
                require(ps==hits,"different actual issued state")
                variants=[("original",std)]
                if std:variants.append(("conditioned",pack(pin,lo,hi,last,std)))
                choices=[]
                for label,w in variants:
                    require(read(pin,t,k,lo,hi,w,bodies,latest=last)==list(zip(ps,bodies,strict=True)),
                            "conditioned AVL changed the old query")
                    choices.append((len(compress([w,bodies,sides])[0]),label,len(w),len(compress([w,bodies])[0])))
                size,mode,index,no_raw=min(choices)
                from ct_cold_disclosure import TreeHash
                answers.append([len(ps),sha256(encode([ps,tuple(TreeHash.leaf(b) for b in bodies)])).digest()])
                count=dict(queries=1,returned=len(ps),complete_held_bytes=size,native_held_bytes=min(x[3] for x in choices),
                           standard=choices[0][0],index_cbor_or_binary=index,**{"selected_"+mode:1})
                totals.update(count)
                kind="empty-range" if lo==hi else "absent" if k.startswith(b"!!") else "latest" if last else "full" if lo==0 else "suffix"
                cohorts[kind].update(count)
    finally:db.stack.close()
    answer_hash=sha256(encode(answers)).hexdigest()
    require(answer_hash==physical["windows"]["answers"] and totals["standard"]==physical["windows"]["total"]["held_complete_bytes"],
            "changed historical query set or physical price")
    banks={}
    ref=BANKS/case/"compact.json"
    if ref.exists():
        banks=json.loads(ref.read_bytes())
        require(all(b["answers"]==answer_hash for b in banks.values()),"different enrolled native control query")
    report=dict(case=case,answers_sha256=answer_hash,matched_page_columns=True,work_budgets=bounds,conditioned_queries=totals,
                conditioned_cohorts=cohorts,conditioned_banks=banks)
    (out/"frontier.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,totals["complete_held_bytes"],[b["totals"]["complete_held_bytes"] for b in banks.values()],flush=True)


if __name__=="__main__":
    for case in sys.argv[1:]:measure(case)
