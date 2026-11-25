"""Same historical checkpoint, actual query answers, original raw multiproof and matched charged POST boundaries."""

from bisect import bisect_left
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from math import log2
from pathlib import Path
from random import Random
from types import SimpleNamespace
import json
import sys

from bench_incidence_directory import OUT as BANKS,source_batches
from check_carry_splice_source import archive_input,compress
from check_catalog_splice_source import collect,OUT as PRIOR
from check_grouped_incidence_avl import AREA as ORDERED
from check_signed_native_hard import raw_sides
from external_prefix_caps import decode,encode
from grouped_incidence_storage import MAGIC,Store
from incidence_storage import Reader
from multikey_incidence_controls import separated,individual,check
from multikey_incidence_directory import bank_write,grouped_write
from packed_digit_runs import require
from vindex_external_audit import SourceValues


AREA=Path("tmp/multikey-incidence-2026-11-25")


def panels(case,frames,dates):
    rng=Random(7369)
    e=max(range(len(frames)),key=lambda i:(len(frames[i]),i))
    t=dates[e];prev=dates[e-1] if e else 0
    weight=Counter(k for frame in frames[:e+1] for k,_ in frame)
    changed=[k for k,_ in frames[e]]
    dense=[(k,prev,t,False) for k in changed]
    keys=list(sorted(weight))
    minimum=min(weight.values())
    rare=[k for k in keys if weight[k]==minimum]
    count=min(64,max(12,len(changed)))
    selected=sorted(rng.sample(rare,min(count,len(rare))))
    rare_q=[(k,0,t,i%3==0) for i,k in enumerate(selected)]
    existing=sorted(rng.sample(keys,min(max(8,count//2),len(keys))))
    misses=[]
    for k in existing:
        new=k+b"!"
        while new in weight or new in misses:new+=b"!"
        require(len(new)<=1024,"fixture absence escaped approved names")
        misses.append(new)
    mixed=[(k,t//3,t,i%3==1) for i,k in enumerate(sorted(existing+misses))]
    repeated=dense.copy()
    for k in changed[::max(1,len(changed)//6)][:6]:
        repeated.extend([(k,0,t,True),(k,max(0,t-2),t,False)])
    return e,weight,{"actual_update":dense,"uniform_rare":rare_q,"mixed_absences":mixed,"repeated_windows":repeated}


def records_for(qs,posts,rows):
    hits=[]
    for k,lo,hi,last in qs:
        ps=posts.get(k,[])
        v=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
        hits.append(v[-1:] if last else v)
    used=sorted({p for v in hits for p in v})
    return hits,used,[rows[p] for p in used]


def price_scheme(db,snap,mode,t,pin_raw,qs,bodies,sides,gold,expected,folder):
    post_options=[]
    if mode=="ordered":
        pin,node=snap
        w,ans,used,work=grouped_write(db,pin,node,t,qs,post_options=post_options)
    else:
        pin=snap.pin
        w,ans,used,work=bank_write(db,snap,t,qs,post_options=post_options)
    require(ans==gold,"different native publisher output")
    directory=decode(w)[:-1]
    post_candidates=[]
    for post,_,_,meters in post_options:
        encoded=encode([*directory,post])
        size=len(compress([b"joint",encoded,bodies,sides])[0])
        post_candidates.append((size,encoded,meters))
    _,w,meters=min(post_candidates,key=lambda item:item[0])
    work.update(meters)
    if "shared_equal_roots" not in meters:work.pop("shared_equal_roots",None)
    shared,unshared=separated(db,mode,snap,t,qs,decode(w)[-1])
    repeated=individual(db,mode,snap,t,qs)
    candidates={"joint":[w],"samepost":[shared],"individual":repeated}
    sizes={}
    for label,options in candidates.items():
        shapes=[]
        for proof in options:
            whole=compress([label.encode(),proof,bodies,sides])[0]
            small=compress([label.encode(),proof,bodies,b""])[0]
            shapes.append((len(whole),whole,len(proof),len(small)))
        total,wire,proof_size,no_rfc=min(shapes,key=lambda v:v[0])
        verified=check(mode,pin,t,pin_raw,qs,wire)
        require(verified==expected,"different actual verified raw records")
        (folder/(mode+"-"+label+".wire")).write_bytes(wire)
        sizes[label]=dict(bytes=total,index_cbor=proof_size,min_without_RFC=min(v[-1] for v in shapes),
                          answer_sha256=sha256(encode(verified)).hexdigest(),native_proof_bytes_without_records=proof_size)
    return dict(prices=sizes,joint_work=work,repeated_directory_work=unshared,
                same_shared_post_cbor_bytes=len(encode(decode(w)[-1])),
                native_POST_alternatives=[dict(bytes=size,equal_roots=metrics.get("shared_equal_roots",0)) for size,_,metrics in post_candidates])


def run(case):
    data,raw,dates,supplied,approved,policy,src=collect(case)
    frames=source_batches(data,approved,dates)
    require(frames==source_batches(data,supplied,dates),"inconsistent original source")
    posts,calendar=archive_input(PRIOR/case)
    require(calendar==list(dates),"different genuine calendar")
    e,weights,queries=panels(case,frames,dates);t=dates[e]
    out=AREA/case;out.mkdir(parents=True,exist_ok=True)
    native=ORDERED/"neighbors"/case
    fields=decode((native/"pins").read_bytes());identity=sha256(encode([MAGIC,case,True,fields])).digest()
    cache=json.loads((BANKS/case/"cache.json").read_bytes())
    ifp={k:decode((BANKS/case/(k+".pins")).read_bytes()) for k in ("fixed","frequency")}
    report={}
    with ExitStack() as st:
        backing=SourceValues(PRIOR/case,existing=True);st.callback(backing.close)
        ordered=Store(case,native/"standalone-8+heads.rows",identity);st.callback(ordered.stack.close)
        osnap=ordered.snapshot(e)
        require(osnap[0].fields()==fields[e],"different registered original ordered root")
        banks={}
        for mode in ("fixed","frequency"):
            db=Reader(case,BANKS/case/(mode+"-8.rows"),bytes.fromhex(cache[mode]["8"]["identity"]));st.callback(db.close)
            snap=db.snapshot(e+1)
            require(snap.pin.fields()==ifp[mode][e],"different registered packed history")
            banks[mode]=(db,snap)
        for cohort,qs in queries.items():
            folder=out/cohort;folder.mkdir(exist_ok=True)
            raw_pin=raw.at(t).root
            request=encode([e+1,t,raw_pin,qs])
            (folder/"request").write_bytes(request)
            hits,used,bodies=records_for(qs,posts,data)
            expected=[[[p,data[p]] for p in row] for row in hits]
            sides=raw_sides(SimpleNamespace(n=t,root=raw_pin,subroot=backing.subroot),used,dict(zip(used,bodies,strict=True))) if used else b""
            active={k for k,l,h,last in qs if l<h};present=sorted(active & weights.keys())
            g=len(present);total=sum(weights.values())
            oracle=sum(log2(total/(g*weights[k])) for k in present) if g else 0
            row=dict(queries=len(qs),distinct=len(active),positive_names=g,absences=len(active)-g,hits=sum(map(len,hits)),
                     distinct_original_bodies=len(used),body_bytes=sum(map(len,bodies)),raw_RFC_proof_bytes=len(sides),
                     shared_raw_only_wire=len(compress([bodies,sides])[0]),request_bytes=len(request),
                     original_answers_sha256=sha256(encode(expected)).hexdigest(),actual_update_weight=total,
                     weighted_batch_KL_bits=oracle,weighted_plus_cardinality=g+oracle)
            for mode,(db,snap) in [*banks.items(),("ordered",(ordered,osnap))]:
                row[mode]=price_scheme(db,snap,mode,t,raw_pin,qs,bodies,sides,hits,expected,folder)
            report[cohort]=row
            (folder/"report.json").write_text(json.dumps(row,indent=2)+"\n")
            print(case,cohort,row["distinct"],[(m,row[m]["prices"]["individual"]["bytes"],row[m]["prices"]["samepost"]["bytes"],
                                                row[m]["prices"]["joint"]["bytes"]) for m in ("fixed","frequency","ordered")],flush=True)
    (out/"report.json").write_text(json.dumps(dict(case=case,epoch=e+1,original_raw_size=t,
                    source_authority=src,policy=policy.hex(),all_registered_names=len(weights),panels=report),indent=2)+"\n")


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
