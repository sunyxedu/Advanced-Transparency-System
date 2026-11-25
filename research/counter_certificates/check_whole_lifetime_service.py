"""Exercise physical historical key, payload and consistency proofs after an independent raw-origin replay."""

import argparse
from bisect import bisect_left
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
import json
import os
from statistics import median
from time import process_time

from check_raw_rfc_lifetime_service import AREA as RAW_SCOPE, checked_context
from check_shared_window_genesis import config
from check_version_page_service import load
from check_vindex_dated_storage import AREA as FULL
from check_vindex_lifetime_cache import AREA, NAMES, RAW
import ct_cold_disclosure
from ct_cold_disclosure import TreeHash
import external_prefix_caps as cbor
from packed_digit_runs import require
from native_reorder_tape import natural, take
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import AllPerfect, Store, write
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion
from vindex_dated_storage import Archive
import vindex_external_audit
from vindex_external_audit import verify_lookup
from vindex_history import verify_positions
from vindex_joint_lifetime import JointReader


@contextmanager
def hash_meter(emitted=None):
    stats=[0,0]
    def counted(message):
        stats[0]+=1
        stats[1]+=(len(message)+9+63)//64
        result=sha256(message)
        if emitted is not None:
            emitted.append(result.digest())
        return result
    ct_cold_disclosure.sha256=counted
    vindex_external_audit.sha256=counted
    try:
        yield stats
    finally:
        ct_cold_disclosure.sha256=sha256
        vindex_external_audit.sha256=sha256


def issue(db,raw,epoch,key,lo,hi,latest,independent,prior):
    db.reset()
    raw.reset()
    cut=raw.cut(epoch-1)
    value,path,ticket=db.lookup(epoch,key)
    page=db.window(ticket,lo,hi,latest)
    if page is None:
        positions=[]
    elif latest:
        positions=[page.before] if page.before is not None and page.before>=lo else []
    else:
        positions=list(page.hits)
    material=[(p,raw.raw.row(p),inclusion_path(cut,p)) for p in sorted({*positions,independent})]
    return value,path,page,material,consistency_path(cut,prior)


def required_words(value, path, page, payloads, consistency):
    words=set(consistency)
    for _,_,opening in payloads:words.update(opening)
    if page is not None:words.update(page.hidden)
    encoded=BytesIO(path)
    if value is None and path:
        take(encoded,natural(encoded))
        require(natural(encoded)==32,"malformed native absence guard")
        words.add(take(encoded,32))
    elif value is not None:
        words.add(value)
    while encoded.tell()<len(path):
        natural(encoded)
        words.add(take(encoded,32))
    return words


def questions(dates,posts):
    live=sorted((ps[0],k) for k,ps in posts.items())
    hot=max(posts,key=lambda k:(len(posts[k]),k))
    sample=sorted({0,len(dates)-1,*range(0,len(dates),max(1,len(dates)//16))})
    requests=[]
    for index in sample:
        t=dates[index]
        born=bisect_left(live,(t,b""))
        present=live[max(0,born-1)][1]
        for k,lo,hi,latest in ((hot,0,t,True),(present,0,t,False),(b"!!absent-lifetime!!",t//3,t,False),
                                (hot,max(0,t-64),t,False)):
            requests.append((index+1,k,lo,hi,latest,(index*167+3)%t,dates[index-1] if index else 0))
    require(b"!!absent-lifetime!!" not in posts,"test miss is registered")
    return sample,requests


def run(case,core,priced=False,check_restores=False,extra=None):
    os.sched_setaffinity(0,{core})
    folder=AREA/case/"joint"
    dest=AREA/case/"whole"
    manifest=json.loads((dest/"frontier.json").read_bytes())
    authority=json.loads((dest/"source-authority.json").read_bytes())
    scoped=(RAW_SCOPE/case/"original-calendar.cbor").read_bytes()
    src,dates,rows,original,posts,size,stock_roots=load(case)
    pins=[bytes.fromhex(v) for v in authority["map_roots"]]
    require(pins==stock_roots and authority["dates"]==dates,"detached mapper and historical native heads disagree")
    raw_plan=RawPlan(rows,dates)
    _,scope_dates,raw_pins,_,_=cbor.decode(scoped)
    origin="go" if case.startswith("go") else case
    *_,note=config("go" if origin=="go" else "sabre")
    require(scope_dates==dates and raw_pins==raw_plan.roots and checked_context(origin,scoped,note)[0]==size,
            "original signed prefix does not license the selected raw proof scope")
    layout=json.loads((folder/"frontier.json").read_bytes())
    raw_dir=RAW/case
    raw_base=sum((raw_dir/("raw."+k)).stat().st_size for k in ("frames","offsets"))
    sample,requests=questions(dates,posts)
    results={}
    signatures=set()
    arms=(("full","original"),("64","selected"),("64","snapshots"),("quarter","selected"),("quarter","snapshots"))
    if priced:
        arms=(("full","original"),("64","priced"),("64","priced-snapshots"),("64","internal"),
              ("quarter","priced"),("quarter","priced-snapshots"),("quarter","internal"))
        pricing=json.loads((dest/"priced-queries.json").read_bytes())
        for tag in ("64","quarter"):
            manifest["profiles"][tag]["priced"]=pricing["profiles"][tag]
            manifest["profiles"][tag]["priced-snapshots"]=pricing["profiles"][tag]["snapshot_priced"]
            manifest["profiles"][tag]["internal"]=pricing["profiles"][tag]["keep_internal"]
    if extra is not None:
        require(not priced,"select one comparison family per run")
        tags=("quarter",) if extra=="onehash" else ("64","quarter")
        arms=(("full","original"),*((tag,extra) for tag in tags))
        data=json.loads((dest/(extra+".json")).read_bytes())["profiles"]
        for tag in tags:
            manifest["profiles"][tag][extra]=data[tag]
    for tag,mode in arms:
        key=tag+"-"+mode
        if tag=="full":
            db=Archive(FULL/NAMES[case],src,"rank",mapped=True,meter=True)
            raw=AllPerfect(raw_dir,dates,raw_pins)
            total=layout["original_full_index"]+raw_base+(raw_dir/"raw.perfect").stat().st_size+len(scoped)
        else:
            prefix="whole-"+key
            raw_ids=set(cbor.decode((dest/(prefix+"-raw-ids")).read_bytes()))-raw_plan.pin_ids
            raw_path=dest/(prefix+"-raw-bank")
            encoded=write(raw_plan,raw_ids,raw_path)
            raw=Store(raw_dir,raw_path,dates,raw_pins)
            db=JointReader(folder,folder/"literal",prefix,mapped=True,meter=True)
            bank=manifest["profiles"][tag][mode]["map_and_post_bank"]
            total=layout["fully_routed_base_bytes"]+bank+encoded["file_bytes"]+raw_base+len(scoped)
        proof_hash=sha256()
        cases=[]
        try:
            for req in requests:
                e,k,lo,hi,latest,independent,prior=req
                t=dates[e-1]
                with hash_meter() as hashes:
                    start=process_time()
                    value,path,page,payloads,consistency=issue(db,raw,*req)
                    elapsed=process_time()-start
                if tag!="full":
                    require(hashes[0]<=manifest["profiles"][tag][mode]["proved_work"][e-1],
                            "original service proof exceeded certified whole-archive budget")
                verify_lookup(pins[e],k,value,path)
                hits=verify_positions(value,0,t,lo,hi,latest,page)
                ps=posts.get(k,[])
                expected=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                require(list(hits)==(expected[-1:] if latest else expected),"incomplete original window")
                require([p for p,_,_ in payloads]==sorted({*hits,independent}),"missing original payload")
                for p,body,opening in payloads:
                    require(body==rows[p],"wrong original payload bytes")
                    verify_inclusion(t,p,TreeHash.leaf(body),raw_pins[e-1],opening)
                verify_consistency(prior,t,original.at(prior).root,raw_pins[e-1],consistency)
                if mode=="onehash":
                    paid=[]
                    with hash_meter(paid):
                        repeated=issue(db,raw,*req)
                    needed=required_words(value,path,page,payloads,consistency)
                    require(repeated==(value,path,page,payloads,consistency) and len(paid)==len(set(paid))==hashes[0]
                            and set(paid)<=needed,"one-hop plan calculated a word outside the true response")
                page_fields=None if page is None else [page.before,page.hits,page.after,page.hidden,page.ops]
                wire=cbor.encode([value,path,page_fields,payloads,consistency])
                proof_hash.update(len(wire).to_bytes(8,"big")+wire)
                cases.append(dict(hash_calls=hashes[0],sha_blocks=hashes[1],cpu=elapsed,wire=len(wire),
                                  raw_read_bytes=raw.raw.bytes,index_read_bytes=db.reads()[1],
                                  raw_digest_read_bytes=raw.cost().get("word_file_bytes_read",0)))
            same=proof_hash.hexdigest()
            signatures.add(same)
            results[key]=dict(bytes=total,requests=len(cases),wire_sha256=same,
                              sums={k:sum(v[k] for v in cases) for k in cases[0]},
                              max_hash_calls=max(v["hash_calls"] for v in cases),median_hash_calls=median(v["hash_calls"] for v in cases))
            if check_restores and tag!="full":
                restorations=[]
                for e in sorted({1,(len(dates)+1)//2,len(dates)}):
                    raw.reset()
                    start=process_time()
                    with hash_meter() as hashes:
                        map_root=db.restore(e)
                        raw_root=raw.cut(e-1).restore()
                    require(map_root==pins[e] and raw_root==raw_pins[e-1]
                            and hashes[0]==manifest["profiles"][tag][mode]["proved_work"][e-1],
                            "actual three-role restoration misses its exact word certificate")
                    restorations.append(dict(epoch=e,hashes=hashes[0],sha_blocks=hashes[1],cpu=process_time()-start))
                results[key]["full_restores"]=restorations
        finally:
            db.close()
            raw.close()
    require(len(signatures)==1,"different proof or payload from the same origin")
    if priced or extra is not None:
        previous=json.loads((dest/"service.json").read_bytes())["arms"]["full-original"]
        require(previous["wire_sha256"]==next(iter(signatures)),"priced and baseline service queries differ")
    output=dict(arms=results,core=core,dates_checked=[dates[i] for i in sample],scope_bytes=len(scoped),
                registered_source_replay_bytes=authority["input_wire_with_registered_mapper"],
                registered_source_replay_wall=authority["wall"],mapper_installation_bytes=authority["mapper_bytes"])
    target=extra+"-service.json" if extra is not None else "priced-service.json" if priced else "service.json"
    (dest/target).write_text(json.dumps(output,indent=2)+"\n")
    print(case,[(k,v["bytes"],v["sums"]["hash_calls"]) for k,v in results.items()],flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=NAMES)
    cli.add_argument("--core",type=int,default=min(os.sched_getaffinity(0)))
    cli.add_argument("--priced",action="store_true")
    cli.add_argument("--check-restores",action="store_true")
    cli.add_argument("--extra",choices=("onehash","causal"))
    args=cli.parse_args()
    run(args.case,args.core,args.priced,args.check_restores,args.extra)
