"""Prepare exact signed original frames after a previously proved physical CARRY1 checkpoint."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import shutil

import checkpoint_manifest as manifests
from check_ct_certified_service import policy
from ct_semantic_index import verified_journal
import fork_checkpoint as carry
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from source_key_classes import partition,source_input
from source_public_sample import load
import external_prefix_caps as caps
import shared_manifest_source


def prepare(case,ends,folder,root,*,calendar=False,previous=128):
    require(case in ("sabre","go") and previous>=128 and ends and all(previous<n for n in ends),
            "unsupported existing source prefix")
    is_ct=case=="sabre"
    tag="ct" if is_ct else "go"
    vm=root/"ct-semantic-vm-2026-11-18"
    prior=root/"recursive-source-2026-11-20"/("source-"+case)
    source=root/"streaming-source-2026-11-19"/(tag+"-fork")
    corpus=root/"checkpoint-boundaries-2026-11-19"/("sabre8192.json" if is_ct else "go49152.json")
    verifier=(Path(__file__).resolve().parent/"ct_public_prefix.py" if is_ct else root/"streaming-source-2026-11-19/public-go")
    raw=load(corpus.read_bytes(),verifier,case if is_ct else None)
    require(raw.base==0 and max(ends)<=raw.end,"signed corpus does not cover requested growth")
    wasm=root/"typed-belt-argument-2026-11-18/ct-golden.wasm" if is_ct else vm/"sumdb.wasm"
    policy_id=sha256(wasm.read_bytes()).digest()
    image=(source/"source.id").read_text().strip()
    old_cuts=[8,16,56,128] if is_ct else [16,20,128]
    require(not calendar or ends==sorted(set(ends)),"unordered new original publication calendar")
    stop=folder/case
    stop.mkdir(parents=True,exist_ok=True)
    if previous!=128:
        r=shared_manifest_source.Reader((stop/str(previous)/"normalized").read_bytes())
        require(r.take(8)==shared_manifest_source.TAG,"different previously published prefix type")
        history=[]
        base=0
        while r.at<len(r.data):
            m=shared_manifest_source._payload(r,policy_id,base,r.number(4),r.number(4))
            base+=m.count
            history.append(base)
        require(history[:len(old_cuts)]==old_cuts and history[-1]==previous,"different previous raw calendar")
        old_cuts=history
    origin_snapshot=prior if previous==128 else stop/str(previous)/"published"
    seed=stop/("seed" if previous==128 else "seed-"+str(previous))
    seed.mkdir(exist_ok=True)
    copied=seed/"snapshot.bin"
    if not copied.exists():
        shutil.copyfile(origin_snapshot/"snapshot.bin",copied)
    require(sha256(copied.read_bytes()).digest()==sha256((origin_snapshot/"snapshot.bin").read_bytes()).digest(),
            "isolated original prefix snapshot differs")
    latest=seed/str(len(old_cuts))
    latest.mkdir(exist_ok=True)
    shutil.copyfile(origin_snapshot/str(len(old_cuts))/"source.receipt",latest/"source.receipt")
    host=vm/"target/release/ct-semantic-host"
    base=0
    chain=carry.EMPTY_CHAIN
    prefix=[]
    with policy(vm/"reader-policy",wasm,policy_id) as project:
        for i,end in enumerate(old_cuts,1):
            items=raw.slice(base,end)
            labels=project(items)
            m,_=manifests.make(policy_id,base,items,labels)
            chain=carry.append(chain,m.statement())
            expected=carry.source_journal(policy_id,end,i,chain)
            saved=prior if end<=128 else stop/str(end)/"published"
            require(verified_journal(host,image,saved/str(i)/"source.receipt")==expected,
                    "fresh signed corpus is inconsistent with an earlier proved release")
            prefix.append(m)
            base=end
        # Projectors are stateful. Preserve the approved invocation order across the genuine prefix.
        extended=raw.slice(base,max(ends))
        labels=project(extended)
    results={}
    obj=json.loads(corpus.read_bytes())
    signature=obj["SignedHead"] if is_ct else b64decode(obj["SignedHead"],validate=True)
    def external(name):
        return [b64decode(x,validate=True) for x in obj.get(name,[])]
    paths=[]
    total=list(prefix)
    source_end,source_chain=base,chain
    for j,end in enumerate(ends,1):
        dest=stop/str(end)
        dest.mkdir(exist_ok=True)
        start=source_end if calendar else base
        items=raw.slice(start,end)
        rows=labels[start-base:end-base]
        m,handles=manifests.make(policy_id,start,items,rows)
        manifest=m.statement()
        after=carry.append(source_chain if calendar else chain,manifest)
        expected=carry.source_journal(policy_id,end,len(old_cuts)+(j if calendar else 1),after)
        (dest/"input").write_bytes(source_input(start,items,partition(rows)))
        (dest/"manifest").write_bytes(manifest)
        (dest/"expected").write_bytes(expected)
        path=tuple(consistency_path(raw.tree.at(raw.end),end))
        verify_consistency(end,raw.end,raw.tree.at(end).root,raw.tree.at(raw.end).root,path)
        if calendar:
            total.append(m)
            paths.append([str((dest/"input").resolve()),str((dest/"manifest").resolve())])
            source_end,source_chain=end,after
        if not calendar or j==len(ends):
            current=total if calendar else [*prefix,m]
            (dest/"normalized").write_bytes(shared_manifest_source.encode(current))
            signed=[signature,raw.end,raw.tree.at(raw.end).root,path,external("ToHead"),external("ToPinned"),external("AfterPinned")]
            (dest/"signed").write_bytes(caps.encode(signed))
            (dest/"frames.json").write_text(json.dumps(paths if calendar else [
                [str((dest/"input").resolve()),str((dest/"manifest").resolve())]])+"\n")
        results[end]=dict(bytes=sum(map(len,items)),groups=len(handles),occurrences=sum(v.ref.count for _,v in handles),
                          original_rfc=raw.tree.at(end).root.hex(),to_signed_sample=[v.hex() for v in path],
                          statement_sha256=sha256(manifest).hexdigest(),chain=expected[-32:].hex())
    report=dict(case=case,image=image,policy=policy_id.hex(),signed_head=raw.signed_size,covered_raw_sample=raw.end,
                corpus_sha256=sha256(corpus.read_bytes()).hexdigest(),original_rfc128=raw.tree.at(128).root.hex(),
                old_calendar=old_cuts,snapshot_sha256=sha256(copied.read_bytes()).hexdigest(),old_chain=chain.hex(),
                targets=results)
    (stop/("prepared.json" if previous==128 else "prepared-from-"+str(previous)+".json")).write_text(json.dumps(report,sort_keys=True)+"\n")
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("ends",nargs="+",type=int)
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    p.add_argument("--root",type=Path,default=Path("tmp"))
    p.add_argument("--calendar",action="store_true")
    p.add_argument("--previous",type=int,default=128)
    args=p.parse_args()
    print(json.dumps(prepare(args.case,args.ends,args.folder,args.root,calendar=args.calendar,previous=args.previous),sort_keys=True))
