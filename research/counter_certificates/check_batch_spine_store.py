"""Publish, cold-open and authenticate a simultaneous-version archive directly from its signed raw source."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from contextlib import closing
from dataclasses import astuple
from hashlib import sha256
import json
from pathlib import Path
from resource import getrusage, RUSAGE_SELF
from struct import pack
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time
from types import SimpleNamespace

from backward_radix_store import Common
from batch_spine_service import Archive as Publisher
from batch_spine_store import Archive, Release, issue_join, verify, write
from bench_backward_radix_store import stats, track, trusted
from carry_cut_splice_input import input_for
from check_causal_native_archive import authority as original_authority
from check_ct_certified_service import policy as mapper
from compare_backward_origin import check_input
from compare_backward_workload import AREA as SOURCES, NAMES, decompress, schedule
import checkpoint_manifest
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from external_prefix_caps import decode, encode
import fork_checkpoint
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_cold_windows import authenticate_raw
from vindex_external_audit import SourceValues


REPO=Path(__file__).resolve().parents[2]
AREA=REPO/"tmp/batch-spine-store-2026-11-25"
GUEST=REPO/"tmp/batch-spine-source-2026-11-25"
SMALL={"sabre16":("sabre",16),"go144":("go",144),"sabre464":("sabre",464)}
LARGE={name:case for case,name in NAMES.items()}
HERE=Path(__file__).resolve()


def read_source(name):
    if name in SMALL:
        case,n=SMALL[name]
        original=input_for(case,n)
        chain=original.prior
        dates=[s["end"] for s in original.stages]
        with closing(SourceValues(original.archive,existing=True)) as rows:
            records=[rows.rows(i) for i in range(n)]
            final_raw=rows.subroot(0,n)
        trust,wasm,driver,notes,_,_=trusted(name)
        require(trust==original.trust and sha256(wasm.read_bytes()).digest()==trust.policy,"different source enrollment")
        signed=signed_link(trust.origin,original.signed,SimpleNamespace(size=n,raw=final_raw),notes)[0]
        with mapper(driver,wasm,trust.policy) as project:
            labels=[]
            for i in range(0,n,128):labels.extend(project(records[i:i+128]))
        evidence=[b"SpPrior1",case,list(astuple(trust)),original.signed,original.parent.read_bytes(),dates]
        return records,labels,dates,trust.raw_image,trust.policy,sha256(chain).digest(),evidence,signed,None
    case=LARGE[name]
    folder=SOURCES/case
    cfg=decode((folder/"public.cfg").read_bytes())
    e=max(int(f.name.split("-")[1]) for f in folder.glob("source-[0-9]*"))
    packet=decompress((folder/f"source-{e}").read_bytes())
    _,labels,signed,_=check_input(cfg,packet)
    dates,n,records,_,sig,bridge,*remaining=packet
    require(not bridge and not remaining and n==len(records),"not a complete originally signed source panel")
    external,frames,operator,_=original_authority(case,dates)
    require(external==sig,"different native external registration")
    trust=trusted(name)[0]
    evidence=[b"SpReplay",cfg[0],cfg[2],external,frames,operator.read_bytes(),dates]
    plan=decode((folder/"schedule").read_bytes())
    return records,labels,dates,trust.raw_image,cfg[2],None,evidence,signed,plan


def assemble(records,labels,dates,image,policy,parent):
    raw=Directory(TreeHash,True)
    issues=Directory(SimpleNamespace(join=issue_join,empty=sha256(b"SpEmp001").digest()),True)
    archive=Publisher()
    posts=defaultdict(list);cuts=[]
    chain=fork_checkpoint.EMPTY_CHAIN
    def seal(e,n):
        h=archive.history.heads[-1]
        c=Release(e,n,h.slots,h.profile,raw.root(),chain,h.token)
        cuts.append(c);issues.append_leaf(c.digest())
    seal(0,0)
    last=0
    for e,n in enumerate(dates,1):
        groups=defaultdict(list)
        for p in range(last,n):
            raw.append_leaf(TreeHash.leaf(records[p]))
            for k in set(labels[p]):groups[k].append(p);posts[k].append(p)
        manifest,_=checkpoint_manifest.make(policy,last,records[last:n],labels[last:n])
        chain=fork_checkpoint.append(chain,manifest.statement())
        archive.publish(n,groups);seal(e,n);last=n
    c=cuts[-1]
    implied=sha256(fork_checkpoint.source_journal(policy,c.end,c.epoch,c.chain)).digest()
    require(parent is None or implied==parent,"incorrect original CARRY journal for real data")
    journal=(b"SpSrc001"+image+policy+implied+pack(">QQ",c.epoch,c.end)+c.raw+c.chain+
             pack(">QQ",c.slots,c.profile)+c.token+issues.root())
    return archive,cuts,posts,raw,journal


def answer_hash(groups):
    return sha256(encode([[[p,sha256(b).digest()] for p,b in group] for group in groups])).digest()


def build(name,format="typed"):
    root=AREA/name;root.mkdir(parents=True,exist_ok=True)
    begin,cpu=perf_counter(),process_time()
    rows,labels,dates,image,policy,parent,role,signed,plan=read_source(name)
    orig=stats(begin,cpu)
    begin,cpu=perf_counter(),process_time()
    publisher,cuts,posts,raw,journal=assemble(rows,labels,dates,image,policy,parent)
    compilation=stats(begin,cpu)
    if name in SMALL:
        require((GUEST/name/"journal").read_bytes()==journal,"different independent original policy-VM execution")
    plan=list(plan or schedule(dates,posts,raw))
    if name in SMALL:
        plan.append(["genesis",0,0,TreeHash.empty,[[b"!missing",0,0,False]]])
        for c in cuts[1:]:
            names=sorted(posts,key=lambda k:(-len(posts[k]),k))[:3]+[b"~unissued~"]
            plan.append(["source",c.epoch,c.end,c.raw,[[k,max(0,c.end-8),c.end,False] for k in names]])
    gold=[];native=[]
    for _,e,n,rawroot,qs in plan:
        require((n,rawroot)==(cuts[e].end,cuts[e].raw),"wrong old genuine scope")
        ans=[];win=[]
        for k,lo,hi,last in qs:
            positions=posts.get(k,())
            found=positions[bisect_left(positions,lo):bisect_left(positions,hi)]
            if last:found=found[-1:]
            ans.append([(p,rows[p]) for p in found])
            win.append(publisher.window(e,k,lo,hi,last))
        gold.append(answer_hash(ans));native.append(sha256(encode(win)).digest())
    (root/"reference").write_bytes(encode([plan,[c.fields() for c in cuts],gold,journal,signed,native]))
    begin,cpu=perf_counter(),process_time()
    repair=int(format[6:]) if format.startswith("repair") and format[6:].isdecimal() else None
    require(format in ("typed","geometry","implicit","relation") or repair is not None,"unknown physical token format")
    fields=write(root/("archive" if format=="typed" else format),publisher,rows,cuts,role,
                 geometry=False if format=="typed" else "implicit" if format=="relation" or repair is not None else format,
                 clock_format="auto" if format=="relation" or repair is not None else "relative",repair_budget=repair)
    price=stats(begin,cpu)
    fields.update(source=orig,compile=compilation,physical_build=price,raw_records=len(rows),keys=len(posts),
                  events=len(publisher.history.events),epochs=len(dates),original_signed_size=signed,
                  source_receipt_present=(GUEST/name/"receipt").exists(),
                  journal_sha256=sha256(journal).hexdigest(),peak_rss_kib=getrusage(RUSAGE_SELF).ru_maxrss)
    (root/("build.json" if format=="typed" else format+"-build.json")).write_text(json.dumps(fields,indent=2)+"\n")
    print(name,fields["tokens"],sum(fields["physical"].values()),flush=True)


def serve(folder,queries,out):
    out=Path(out);plan=decode(Path(queries).read_bytes())
    begin,cpu=perf_counter(),process_time()
    with Archive(folder,mapped=False) as a:
        setup=stats(begin,cpu)
        meters=[f.pages for f in (a.meta,a.names,a.history,a.common.meta,*a.common.files.values())]
        meters.append(track(a.clock.source))
        costs=[]
        for i,(label,e,n,pin,qs) in enumerate(plan):
            for p in meters:p.clear()
            start,cpu=perf_counter(),process_time()
            packet=a.batch(e,n,pin,qs)
            cost=stats(start,cpu)
            wire=encode(packet)
            (out/str(i)).write_bytes(wire)
            costs.append(dict(label=label,epoch=e,raw_size=n,bytes=len(wire),keys=len(qs),bodies=len(packet[-2]),
                              pages4096=sum(map(len,meters)),**cost))
        report=dict(startup=setup,reads=costs,peak_reached_token_handles=a.peak_active,
                    peak_rss_kib=getrusage(RUSAGE_SELF).ru_maxrss)
        (out/"server.json").write_text(json.dumps(report))


def pay_certificate(name,expected):
    from batch_spine_source import bind
    folder=AREA/name/"archive";receipt=GUEST/name/"receipt"
    if not receipt.exists():return None
    trust,_,_,notes,host,_=trusted(name)
    image=(GUEST/"approved/batch_spine_source.id").read_text().strip()
    with Common(folder,meter=False) as source:
        role=source.authority()
        require(role[0]==b"SpPrior1","wrong public source mode")
    actual=verified_journal(host,image,receipt)
    require(actual==expected and bind(actual,trust,role[3],notes)>0,"unverified genuine issuance history")
    # Receipt and payload archive have separate immutable lifetimes. The total tariff includes both.
    target=AREA/name/"published.receipt"
    if not target.exists():
        with TemporaryDirectory(dir=target.parent) as tmp:
            staged=Path(tmp)/"native";staged.write_bytes(receipt.read_bytes());staged.replace(target)
    require(target.read_bytes()==receipt.read_bytes(),"different retained original receipt")
    return dict(bytes=target.stat().st_size,image=image,sha256=sha256(target.read_bytes()).hexdigest())


def check(name,format="typed"):
    root=AREA/name;folder=root/("archive" if format=="typed" else format)
    plan,cut_fields,gold,journal,signed,native=decode((root/"reference").read_bytes())
    cuts=[Release(*f) for f in cut_fields]
    with TemporaryDirectory() as tmp:
        out=Path(tmp);q=out/"questions";q.write_bytes(encode(plan))
        proc=run([sys.executable,HERE,"serve",str(folder),q,out],cwd=out,capture_output=True)
        require(proc.returncode==0,proc.stderr.decode()[-1500:])
        report=json.loads((out/"server.json").read_text())
        certificate=pay_certificate(name,journal)
        begin,cpu=perf_counter(),process_time()
        trust,wasm,driver,notes,host,_=trusted(name)
        with Common(folder,mapped=True,meter=False) as source:
            role=source.authority()
            rows=[source.raw(i) for i in range(source.raw_count)]
            actual_raw=source.raw_root(0,len(rows))
        require(sha256(wasm.read_bytes()).digest()==trust.policy and actual_raw==cuts[-1].raw,
                "different enrolled source bytes or policy")
        if role[0]==b"SpPrior1":
            require(encode(role[2])==encode(list(astuple(trust))),"substituted original issuer or mapper")
            p=out/"raw-parent";p.write_bytes(role[4])
            prior=verified_journal(host,trust.raw_image.hex(),p)
            parent=sha256(prior).digest()
            proven=signed_link(trust.origin,role[3],SimpleNamespace(size=len(rows),raw=actual_raw),notes)[0]
        else:
            require(role[0]==b"SpReplay" and role[2]==trust.policy,"wrong registered replay package")
            parent=None
            proven=authenticate_raw(role[1],len(rows),actual_raw,role[3],notes)
        require(proven==signed,"different external signed source")
        report["authority"]=stats(begin,cpu)
        begin,cpu=perf_counter(),process_time()
        labels=[]
        with mapper(driver,wasm,trust.policy) as project:
            for a in range(0,len(rows),128):labels.extend(project(rows[a:a+128]))
        _,reconstructed,_,_,original=assemble(rows,labels,role[-1],trust.raw_image,trust.policy,parent)
        require(reconstructed==cuts and original==journal,"fresh replay differs from historical claims")
        report["full_signed_replay"]=stats(begin,cpu)
        keys=returned=0
        for i,(_,e,n,pin,questions) in enumerate(plan):
            data=decode((out/str(i)).read_bytes())
            require(sha256(encode(data[2])).digest()==native[i],"cold opening differs from native point or page")
            begin,cpu=perf_counter(),process_time()
            records=verify(original,cuts[e],questions,data)
            report["reads"][i]["verify"]=stats(begin,cpu)
            require(answer_hash(records)==gold[i],"different real original response")
            keys+=len(questions);returned+=sum(map(len,records))
        report.update(verified_windows=keys,raw_bodies=returned,certificate=certificate,original_signed_size=proven)
        (root/("cold.json" if format=="typed" else format+"-cold.json")).write_text(json.dumps(report,indent=2)+"\n")
    print(name,keys,returned,bool(certificate),flush=True)


def issued_send(folder,receipt,requests,backend,form):
    from multihead_repair_receiver import best_transport
    from ordered_catalog_cold_crossover import best
    from check_source_receipt_transport import pack_cert
    from backward_radix_store import Archive as Earlier
    kind=Archive if backend=="spine" else Earlier
    _,e,n,pin,qs=decode(Path(requests).read_bytes())
    cert=Path(receipt).read_bytes()
    if form!="original":
        cert=pack_cert(cert,form,"radix")
    with kind(folder,mapped=False) as archive:
        signature=archive.common.authority()[3]
        proof=archive.batch(e,n,pin,qs)
    tag=b"SpDiskR1" if backend=="spine" else b"RdDiskR1"
    wire=best([tag,cert,signature,proof],best_transport(cert)[0])[0]
    sys.stdout.buffer.write(wire)


def issued_receive(configuration,requests):
    from batch_spine_source import bind as authenticate_spine, Cut as SpineCut, verify_cut
    from backward_radix_source import bind as authenticate_backward,Cut as BackCut
    from backward_radix_store import verify_batch as earlier_check
    from detached_graph_read import Trust
    from ordered_catalog_cold_crossover import unpack
    tag,cert,signature,proof=unpack(sys.stdin.buffer.read())
    rules,host,notes,backend,image,transport=decode(Path(configuration).read_bytes())
    trust=Trust(*rules)
    _,e,n,raw,qs=decode(Path(requests).read_bytes())
    require(tag==(b"SpDiskR1" if backend=="spine" else b"RdDiskR1"),"different installed source role")
    with TemporaryDirectory() as tmp:
        p=Path(tmp)/"receipt";p.write_bytes(cert)
        if cert.startswith(b"SrcFri"):
            journalp=Path(tmp)/"journal"
            run([transport,"verify","packet","batch",image,p,journalp],check=True,capture_output=True)
            journal=journalp.read_bytes()
        else:journal=verified_journal(host,image,p)
    if backend=="spine":
        signed=authenticate_spine(journal,trust,signature,notes)
        cut=Release(*proof[0])
        require((e,n,raw)==(cut.epoch,cut.end,cut.raw),"different requested genuine publication")
        got=verify(journal,cut,qs,proof)
    else:
        signed=authenticate_backward(journal,trust,signature,notes)
        cut=BackCut(*proof[0])
        require((e,n,raw)==(cut.index,cut.end,cut.raw),"different requested genuine publication")
        got=earlier_check(cut,qs,proof,journal=journal)
    sys.stdout.buffer.write(encode([signed,answer_hash(got)]))


def issued(name):
    from check_source_receipt_transport import BIN as transport
    root=AREA/name;plan,cuts,gold,journal,signed,native=decode((root/"reference").read_bytes())
    proof=pay_certificate(name,journal)
    require(proof,"actual independently verifiable simultaneous-source proof is not yet present")
    old=REPO/"tmp/backward-radix-store-2026-11-25"/name
    trust,_,_,notes,host,old_image=trusted(name)
    registry=dict(spine=(root/"archive",root/"published.receipt",proof["image"]),
                  backward=(old/"store-8-8-0",REPO/"tmp/backward-radix-source-2026-11-25"/name/"receipt",old_image))
    choices=[i for i,q in enumerate(plan) if q[0] in ("full-hot","absence","latest-hot","mixed")]
    out=root/"issued";out.mkdir(exist_ok=True)
    report=[]
    for i in choices:
        q=plan[i];row={"panel":q[0],"epoch":q[1],"end":q[2],"choices":{}}
        for backend,(folder,receipt,image) in registry.items():
            for form in ("original","forward","positions"):
                with TemporaryDirectory() as tmp:
                    first=Path(tmp)/"query";first.write_bytes(encode(q))
                    cmd=[sys.executable,HERE,"issued-send",folder,receipt,first,backend,form]
                    start=perf_counter();p=run(cmd,cwd=tmp,capture_output=True,check=True)
                    sender=perf_counter()-start
                    receiver=Path(tmp)/"registered"
                    receiver.write_bytes(encode([list(astuple(trust)),str(host),str(notes),backend,image,str(transport)]))
                    start=perf_counter()
                    result=run([sys.executable,HERE,"issued-receive",receiver,first],input=p.stdout,cwd=tmp,
                               capture_output=True,check=True)
                    wall=perf_counter()-start
                    require(decode(result.stdout)==[signed,gold[i]],"different authenticated native first response")
                    key=backend+"-"+form
                    (out/f"{i}-{key}.wire").write_bytes(p.stdout)
                    row["choices"][key]=dict(bytes=len(p.stdout),request=len(first.read_bytes()),
                                              generate_including_compression_wall_s=sender,independent_verify_wall_s=wall)
        report.append(row)
    (out/"prices.json").write_text(json.dumps(report,indent=2)+"\n")
    print(name,len(report),"fresh independent source response panels",flush=True)


if __name__=="__main__":
    action,*args=sys.argv[1:]
    if action=="build":build(*args)
    elif action=="serve":serve(*args)
    elif action=="check":check(*args)
    elif action=="issued-send":issued_send(*args)
    elif action=="issued-receive":issued_receive(*args)
    elif action=="issued":issued(*args)
    elif action=="certificate":
        path=AREA/args[0]/"reference"
        print(pay_certificate(args[0],decode(path.read_bytes())[3]))
    else:raise ValueError("unknown physical spine experiment")
