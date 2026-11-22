"""Recreate the unmodified original BI and BG2 archives over strictly extended certified CARRY1 prefixes."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from time import perf_counter
from types import SimpleNamespace

import binary_historical_control as binary
from check_causal_graph_log import original
from check_ct_certified_service import policy
from check_shared_window_service import Original128,open128,wanted
from check_signed_projection import load
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import group_boundary_log
import checkpoint_manifest as manifests
import fork_checkpoint
from packed_digit_runs import require
import registered_rows
from shared_issuance_cover import Catalogue
from source_public_sample import load as sample_load


def build_case(case,end,*,verified=True,folder=Path("tmp/large-original-source-2026-11-22"),root=Path("tmp"),preview=False):
    require(not preview or not verified,"conditional inputs cannot initialize a verified original directory")
    prior=open128(case,temporary=root)
    dest=folder/case/str(end)
    graph=dest/"indexes"/"graph"
    graph.mkdir(exist_ok=True,parents=True)
    for tag in ("ordinary","group-joint","group-packed"):
        (graph/tag).mkdir(exist_ok=True)
    old=json.loads((folder/case/"prepared.json").read_text())["old_calendar"]
    table=caps.decode((dest/"signed").read_bytes())
    # The original normalized carry includes all frame boundaries, including any earlier extensions.
    from monotone_graph import Reader
    import shared_manifest_source as carry
    r=Reader((dest/"normalized").read_bytes())
    require(r.take(8)==carry.TAG,"wrong normalized public history")
    cuts=[]
    cursor=0
    while r.at<len(r.data):
        m=carry._payload(r,prior.trust.policy,cursor,r.number(4),r.number(4))
        cursor+=m.count
        cuts.append(cursor)
    require(cuts[:len(old)]==old and cuts[-1]==end,"different old source calendar")
    receipt=dest/"published"/str(len(cuts))/"source.receipt"
    is_ct=case=="sabre"
    abi=root/"ct-semantic-vm-2026-11-18"
    image=root/"streaming-source-2026-11-19"/("ct-fork" if is_ct else "go-fork")/"source.id"
    args=SimpleNamespace(corpus=root/"checkpoint-boundaries-2026-11-19"/("sabre8192.json" if is_ct else "go49152.json"),
             verifier=Path(__file__).resolve().parent/"ct_public_prefix.py" if is_ct else prior.notes,
             ct_log="sabre" if is_ct else None,reader=prior.reader,wasm=prior.wasm,image=image,prefix_receipt=receipt,
             receipt_host=prior.host,cuts=cuts,bits=prior.trust.bits,receipts=None,paused=None)
    if preview and not receipt.is_file():
        sample=sample_load(args.corpus.read_bytes(),args.verifier,args.ct_log)
        p=prior.trust.rules()
        tree,raw=sample.tree,sample.rows
        start,chain=0,fork_checkpoint.EMPTY_CHAIN
        frames,names=[],[]
        with policy(prior.reader,prior.wasm,prior.trust.policy) as project:
            for target in cuts:
                slab=sample.slice(start,target)
                labels=project(slab)
                m,_=manifests.make(prior.trust.policy,start,slab,labels)
                statement=m.statement()
                after=fork_checkpoint.append(chain,statement)
                frames.append(SimpleNamespace(before=chain,after=after,journal=statement))
                names.extend(labels)
                chain,start=after,target
        require(fork_checkpoint.source_journal(prior.trust.policy,end,len(cuts),chain)==(dest/"expected").read_bytes(),
                "conditional source preview differs from the independently executed original frame")
        ends=cuts
    else:
        p,tree,raw,names,frames,ends,_=original(args)
    require(p.scope==prior.trust.rules().scope,"different original mapper namespace")
    rows=tuple(raw[:end])
    names=names[:end]
    ordinary=binary.Archive(p,prior.trust,tree,raw)
    grouped=group_boundary_log.Archive(p,tree,rows,joint_births=True)
    start=0
    for f,stop in zip(frames,ends,strict=True):
        ordinary.append(f,rows[start:stop],names[start:stop])
        grouped.append(f,names[start:stop])
        start=stop
    bundles={"ordinary":[ordinary.issuance(i) for i in range(len(cuts)+1)],
             "grouped":[grouped.issued(i) for i in range(len(cuts)+1)]}
    views={"ordinary":[s.state for s in ordinary.states],"grouped":[
        registered_rows.View(s.index,s.root,s.cut,*grouped.roots[i]) for i,s in enumerate(grouped.states)]}
    require(ordinary.states[:len(old)+1]==prior.ordinary.states and grouped.states[:len(old)+1]==prior.grouped.states,
            "previously certified original target history changed")
    for k in ("ordinary","grouped"):
        require(views[k][:len(old)+1]==prior.views[k],"changed an actual issued auxiliary root")
    # An earlier newly certified experimental release may itself serve as the next seed.
    for epoch in range(len(old)+1,len(cuts)):
        earlier=folder/case/str(cuts[epoch-1])
        prior_link=caps.decode((earlier/"signed").read_bytes())
        for kind in ("ordinary","grouped"):
            file=earlier/"indexes"/(kind+".receipt")
            if not file.exists() and preview:
                continue
            if kind=="ordinary":
                earlier_source=binary.verify_source(prior.trust,prior.images[kind],[file],prior.host,prior_link,prior.notes)
                require(earlier_source[1]==ordinary.states[epoch],"different already certified experimental BI root")
            else:
                earlier_source=registered_rows.verify_source(prior.trust,prior.images[kind],[file],prior.host,prior_link,prior.notes,
                                                            grouped=True,joint_births=True)
                require(earlier_source[1]==grouped.states[epoch],"different already certified experimental BG2 root")
    receipts={k:dest/"indexes"/(k+".receipt") for k in ("ordinary","grouped")}
    sources={}
    catalogues={}
    if verified:
        sources={"ordinary":binary.verify_source(prior.trust,prior.images["ordinary"],[receipts["ordinary"]],prior.host,table,prior.notes),
                 "grouped":registered_rows.verify_source(prior.trust,prior.images["grouped"],[receipts["grouped"]],prior.host,
                                                 table,prior.notes,grouped=True,joint_births=True)}
        for k,reader in (("ordinary",binary),("grouped",registered_rows)):
            require(views[k]==[reader.at(sources[k],*bundle) for bundle in bundles[k]],"unproved or inconsistent archive")
            catalogues[k]=Catalogue(sources[k],bundles[k])
    # Preserve all held native queries and include windows whose endpoints and output lie in the new extension.
    terms=sorted({k for group in names for k in group}|{b"no-such-extended-native-key"})
    previous_graph=prior.graph if cuts[-2]==128 else folder/case/str(cuts[-2])/"indexes/graph"
    inherited={"ordinary":load(previous_graph/"ordinary","requests"),"grouped":load(previous_graph/"group-packed","requests")}
    boundary=cuts[-2]
    requests={}
    for k in ("ordinary","grouped"):
        v=views[k][-1]
        aux=v.mapping if k=="ordinary" else v.root
        extra=[[len(cuts),t,tree.at(t).root,name,a,t,last,aux]
               for t in sorted({boundary,boundary+1,(boundary+end)//2,end}) for name in terms
               for a in sorted({0,min(boundary,t),t//2})
               for last in (False,True)]
        requests[k]=[*inherited[k],*extra]
    data=Original128(graph,prior.host,prior.notes,prior.trust,table,tree,rows,names,ordinary,grouped,sources,
                     receipts,prior.images,catalogues,views,requests,prior.reader,prior.wasm)
    outputs=wanted(data,requests["ordinary"][len(inherited["ordinary"]):])
    gold=[*load(previous_graph,"answers"),*[sha256(caps.encode(v)).digest() for v in outputs]]
    require(len(requests["grouped"])==len(gold),"mismatched historical query extensions")
    # Disjoint providers may open the same immutable case concurrently. Publish assets by rename.
    def publish(dir_,name,value):
        body=caps.encode(value)
        path=dir_/name
        if not path.is_file() or path.read_bytes()!=body:
            tmp=dir_/(name+".next-"+str(os.getpid()))
            tmp.write_bytes(body)
            os.replace(tmp,path)
    publish(graph,"trust",load(prior.graph,"trust"))
    publish(graph,"signed-head",table)
    publish(graph,"answers",gold)
    publish(graph/"ordinary","requests",requests["ordinary"])
    publish(graph/"group-packed","requests",requests["grouped"])
    publish(graph/"ordinary","views",bundles["ordinary"])
    publish(graph/"group-joint","views",bundles["grouped"])
    return data


def run(case,end,kind,folder,root,prove):
    d=build_case(case,end,verified=False,folder=folder,root=root)
    dest=folder/case/str(end)/"indexes"
    last=len(d.views[kind])-1
    data,expected=d.ordinary.job() if kind=="ordinary" else d.grouped.job(d.trust,0,last)
    prefix=dest.parent/"published"/str(last)/"source.receipt"
    program=root/"horizon-projection-2026-11-21"/("final-binary_issuances.bin" if kind=="ordinary" else "final-registered_rows.bin")
    incoming=dest/(kind+".input")
    incoming.write_bytes(data)
    (dest/(kind+".expected")).write_bytes(expected)
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve()),
             RAYON_NUM_THREADS=os.environ.get("RAYON_NUM_THREADS","12"))
    env.pop("RISC0_DEV_MODE",None)
    start=perf_counter()
    with (dest/(kind+".execute.log")).open("w") as log:
        subprocess.run([d.host,"execute",program,incoming,dest/(kind+".journal"),prefix],env=env,stdout=log,stderr=log,check=True)
    require((dest/(kind+".journal")).read_bytes()==expected,"native guest produced a different original state")
    elapsed=perf_counter()-start
    receipt=d.receipts[kind]
    seconds=None
    if prove:
        start=perf_counter()
        with (dest/(kind+".prove.log")).open("w") as log:
            subprocess.run([d.host,"prove",program,incoming,receipt,"succinct",prefix],env=env,stdout=log,stderr=log,check=True)
        seconds=perf_counter()-start
        require(verified_journal(d.host,d.images[kind],receipt)==expected,"wrong resolved original directory receipt")
        native=(binary.verify_source(d.trust,d.images[kind],[receipt],d.host,d.signature,d.notes) if kind=="ordinary"
                else registered_rows.verify_source(d.trust,d.images[kind],[receipt],d.host,d.signature,d.notes,grouped=True,joint_births=True))
        archived=d.ordinary if kind=="ordinary" else d.grouped
        for i,view in enumerate(d.views[kind]):
            actual=(binary.at(native,*archived.issuance(i)) if kind=="ordinary" else registered_rows.at(native,*archived.issued(i)))
            require(actual==view,"actual native history differs from the expected old or new view")
    return dict(case=case,end=end,kind=kind,epochs=last,source_assumption=sha256(prefix.read_bytes()).hexdigest(),
                image=d.images[kind],input=len(data),journal=len(expected),execute_seconds=elapsed,prove_seconds=seconds,
                receipt_bytes=receipt.stat().st_size if prove else None,
                receipt_sha256=sha256(receipt.read_bytes()).hexdigest() if prove else None,
                old_and_extended_views=len(d.views[kind]),requests=len(d.requests[kind]))


def prepare_conditional(case,end,kind,folder,root):
    d=build_case(case,end,verified=False,folder=folder,root=root,preview=True)
    dest=folder/case/str(end)/"indexes"
    last=len(d.views[kind])-1
    data,expected=d.ordinary.job() if kind=="ordinary" else d.grouped.job(d.trust,0,last)
    (dest/(kind+".input")).write_bytes(data)
    (dest/(kind+".expected")).write_bytes(expected)
    return dict(only_conditional_inputs=True,source_assumption_sha256=sha256((dest.parent/"expected").read_bytes()).hexdigest(),
                expected_directory_journal_sha256=sha256(expected).hexdigest(),input_bytes=len(data),epochs=last)


def resolve(case,end,kind,folder,root):
    # The real terminal source must now exist and verify; no preview is permitted on this path.
    d=build_case(case,end,verified=False,folder=folder,root=root)
    dest=folder/case/str(end)/"indexes"
    epoch=len(d.views[kind])-1
    data,expected=d.ordinary.job() if kind=="ordinary" else d.grouped.job(d.trust,0,epoch)
    require((dest/(kind+".input")).read_bytes()==data and (dest/(kind+".expected")).read_bytes()==expected,
            "conditional inputs do not match the independently verified original")
    certificate=dest.parent/"published"/str(epoch)/"source.receipt"
    typed=verified_journal(d.host,d.trust.raw_image.hex(),certificate)
    require(typed==(dest.parent/"expected").read_bytes(),"changed final original source journal")
    tool=folder/"target/release/conditional_source_index"
    program=root/"horizon-projection-2026-11-21"/("final-binary_issuances.bin" if kind=="ordinary" else "final-registered_rows.bin")
    command=[tool,"resolve",d.images[kind],program,dest/(kind+".expected"),d.trust.raw_image.hex(),dest.parent/"expected"]
    pending=dest/(kind+".requires-carry")
    env=dict(os.environ,RAYON_NUM_THREADS=os.environ.get("RAYON_NUM_THREADS","12"))
    env.pop("RISC0_DEV_MODE",None)
    previous=d.views["ordinary"][-2].size
    history=(root/"recursive-source-2026-11-20"/("source-"+case) if previous==128
             else folder/case/str(previous)/"published")
    earlier=history/str(epoch-1)/"source.receipt"
    probe=subprocess.run([*command,earlier,pending,dest/(kind+".wrong-parent")],env=env,capture_output=True)
    require(probe.returncode!=0 and b"different genuine source" in probe.stderr,"wrong source was accepted")
    receipt=d.receipts[kind]
    if not receipt.exists():
        result=subprocess.run([*command,certificate,pending,receipt],env=env,capture_output=True)
        require(result.returncode==0,"stock assumption resolution failed: "+result.stderr.decode(errors="replace"))
        (dest/(kind+".resolution.json")).write_bytes(result.stdout)
    require(verified_journal(d.host,d.images[kind],receipt)==expected,"stock client rejects the final directory")
    native=(binary.verify_source(d.trust,d.images[kind],[receipt],d.host,d.signature,d.notes) if kind=="ordinary"
            else registered_rows.verify_source(d.trust,d.images[kind],[receipt],d.host,d.signature,d.notes,grouped=True,joint_births=True))
    for i,view in enumerate(d.views[kind]):
        got=(binary.at(native,*d.ordinary.issuance(i)) if kind=="ordinary" else registered_rows.at(native,*d.grouped.issued(i)))
        require(got==view,"verified original historical view differs")
    return dict(case=case,end=end,kind=kind,epochs=epoch,source_assumption_sha256=sha256(certificate.read_bytes()).hexdigest(),
                source_journal_sha256=sha256(typed).hexdigest(),image=d.images[kind],input_bytes=len(data),
                original_journal_bytes=len(expected),receipt_bytes=receipt.stat().st_size,
                receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),wrong_earlier_parent_rejected=True,
                all_original_issued_views=len(d.views[kind]),original_signed_size=native[2],requests=len(d.requests[kind]))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("execute","prove","conditional-input","resolve"))
    p.add_argument("case",choices=("go","sabre"))
    p.add_argument("end",type=int)
    p.add_argument("kind",choices=("ordinary","grouped"))
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    p.add_argument("--root",type=Path,default=Path("tmp"))
    a=p.parse_args()
    if a.action=="conditional-input":
        value=prepare_conditional(a.case,a.end,a.kind,a.folder,a.root)
    elif a.action=="resolve":
        value=resolve(a.case,a.end,a.kind,a.folder,a.root)
    else:
        value=run(a.case,a.end,a.kind,a.folder,a.root,a.action=="prove")
    print(json.dumps(value,sort_keys=True))
