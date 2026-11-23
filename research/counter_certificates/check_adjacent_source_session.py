"""Open real Go20 groups, validate short-ID allocation and answer windows through two independently authorized later cuts."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import adjacent_cohort_archive as packed
import adjacent_source_session as service
import causal_cochange_origin as chronology
from check_causal_cochange_origin import HOST, NATIVE, SEED, image, location, physical, public
from check_cochange_resume import windows,wire_digest
from check_cochange_source import data
from check_shared_window_service import wanted
import cochange_checkpoint as stock
import cochange_archive_storage as storage
from cochange_merkle_map import Session
from cochange_posting_index import Archive, posting_updates, source_step
from cochange_resume_session import body
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
import external_prefix_caps as caps
import ownerless_cochange
from multihead_repair_receiver import best_transport, transport
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path
import rank_batch_service as native
import rfc_source_batch as raw
import shared_manifest_source as carry
import shared_issuance_cover as issued
import shared_window_codec as codec
import shared_window_service as window


ENTRY = Path(__file__).resolve()
OUT = Path("tmp/adjacent-source-session-2026-11-23")


def detached(mode, packet, *, requests=None, retained=None):
    graph, _, _, _, notes = public("go")
    wire = best_transport(packet)[0]
    with TemporaryDirectory() as scratch:
        root = Path(scratch)
        for name,value in (("trust",graph/"trust"),("verified-host",HOST),("go-note",notes)):
            (root/name).symlink_to(value.resolve(strict=True))
        (root/"programs").write_text(image(NATIVE)+"\n"+image(SEED))
        (root/"packet").write_bytes(wire)
        if requests is not None:
            (root/"questions").write_bytes(codec.encode(window.pack_questions(requests))[0])
        if retained is not None:
            (root/"retained").write_bytes(retained)
            (root/"trusted-digest").write_bytes(sha256(retained).digest())
        env = {**os.environ,"PYTHONDONTWRITEBYTECODE":"1"}
        env.pop("RISC0_DEV_MODE",None)
        check=subprocess.run([sys.executable,ENTRY,mode],cwd=root,env=env,capture_output=True)
        if check.returncode:
            raise RuntimeError(check.stderr.decode(errors="replace"))
        return caps.decode(check.stdout),len(wire)


def cold(mode):
    trust = Trust(*caps.decode(Path("trust").read_bytes()))
    native_id,seed_id=Path("programs").read_text().splitlines()
    host,notes=Path("verified-host").resolve(),Path("go-note").resolve()
    packet=transport(Path("packet").read_bytes())
    if mode=="begin":
        held,work=service.begin(trust,native_id,seed_id,host,notes,2,20,packet)
        return [held,work]
    held=Path("retained").read_bytes()
    pin=Path("trusted-digest").read_bytes()
    qs=window.read_questions(codec.decode(Path("questions").read_bytes()))
    if mode=="early":
        ans,work=service.seed_queries(trust,native_id,pin,held,qs,packet)
    elif mode=="native":
        ans,work=chronology.resume_native(trust,native_id,host,notes,pin,held,qs,caps.encode(packet))
    else:
        ans,work=service.resume(trust,native_id,host,notes,pin,held,qs,packet)
    return [wire_digest(ans),sum(map(len,ans)),work]


def seed(trust,notes):
    base=location("go")
    early_id=image(NATIVE)
    small=verified_journal(HOST,early_id,base/"original.receipt")
    signed=caps.decode((base/"early.signature").read_bytes())
    true=carry.authenticate(trust,physical("go"),HOST)
    opened=carry.disclose(true,signed,(base/"original.normalized").read_bytes(),notes)
    legacy=Archive(trust.policy,trust.rules().scope)
    hist=Directory(TreeHash,True)
    for frame in opened.manifests:
        legacy.append(frame)
        head=legacy.states[-1]
        hist.append_leaf(stock.seal_leaf(head.epoch,head))
    old=legacy.states[-1]
    require((old.epoch,old.size,old.chain)==(2,true.size,true.target) and old.size==20,"early mapper horizon")
    original=[b"CHseed01",(base/"cohort.receipt").read_bytes(),small,signed,body(old),
              inclusion_path(hist.at(hist.count),old.epoch-1)]
    reader=Session(store=legacy.nodes)
    entries=service.complete_groups(ownerless_cochange.State.seed(old),reader)
    new,work=service.convert(entries,old.groups.count,retain=True)
    return legacy,new,[b"CAseed01",original,reader.emitted],opened,work


def run():
    OUT.mkdir(exist_ok=True,parents=True)
    _,trust,_,_,notes=public("go")
    legacy,archive,prior,initial,seed_work=seed(trust,notes)
    (held,converted),cost=detached("begin",prior)
    require(all(converted[k]==v for k,v in seed_work.items()),"independent converted Go20 seed differs")
    saved,published=service.open_held(trust,image(NATIVE),sha256(held).digest(),held)
    require(published==archive.states[0],"unlicensed adjacency at the original Go20 cut")
    old_seed=caps.decode(held)[1]
    s,manifests,carry_file=data("go",144)
    later=carry.authenticate(trust,carry_file,HOST)
    endpoint=s.sources["ordinary"][1]
    require((later.size,later.epochs,later.target)==(endpoint.state.size,endpoint.index,endpoint.vm)
            and tuple(initial.manifests)==tuple(manifests[:2]),"different existing cut or source issuer")
    intervals=[json.loads((location("go")/"operator-extension.json").read_bytes())["Proof"],
               consistency_path(s.ordinary.directory.at(endpoint.index),2),consistency_path(s.tree.at(144),20)]
    intervals[0]=[bytes.fromhex(x) for x in intervals[0]]
    seed_endpoint=saved[0]
    first=service.clock(trust,2,20,seed_endpoint.state.raw,seed_endpoint.vm)
    clocks=[first]; frontier=[h for _,h in legacy.peaks]
    seed_peaks=frontier.copy(); phases=[]; operations=[]
    full_keys=ownerless_cochange.Archive(legacy.states[-1],legacy.nodes,legacy.membership,legacy.peaks)
    for m in manifests[2:]:
        changes=posting_updates(legacy.postings,m.rows)
        _,baseline=full_keys.append(m,changes)
        rows,n,peaks,continuation=source_step(clocks[-1],m,changes,frontier)
        proof,stats=archive.append(rows,1)
        frontier=[h for _,h in peaks]
        clocks.append(service.clock(trust,len(clocks)+2,n,raw.fold(frontier),continuation))
        phases.append([carry.encode([m]),changes,proof])
        operations.append(dict(stats,aligned_long_key_created=baseline["created"],
                               aligned_long_key_opened=baseline["opened"],
                               publisher_structural_and_row_blocks=stats["structural_blocks"]+2*stats["row_hashes"],
                               aligned_long_key_publisher_blocks=3*baseline["created"]))
    payload,retained=packed.dump(archive)
    restored=packed.load(payload)
    require(restored.states==archive.states,"pending CA roots differ after packing")
    (OUT/"directory").write_bytes(payload)
    report=dict(seed_wire=cost,seed=converted,independent_early_receipt_sha256=sha256(prior[1][1]).hexdigest(),
                old_original_issuer_sha256=sha256(prior[1][2]).hexdigest(),
                terminal_carry_sha256=sha256(carry_file.read_bytes()).hexdigest(),
                new_original_sha256=sha256(s.receipts["ordinary"].read_bytes()).hexdigest(),
                earlier_operator_size=saved[1],later_operator_size=s.sources["ordinary"][2],
                retained=dict(retained,sha256=sha256(payload).hexdigest()),updates=operations,roles={},
                aligned_long_key_directory=storage.directory(full_keys.states.values(),full_keys.nodes,grouped=True),
                aligned_long_key_locator=storage.locator(full_keys.locator,endpoint.index),
                common_original_read_archive=storage.shared_original(s))
    for label,target in (("early",2),("middle",3),("late",4),("all",4)):
        qs=s.requests["ordinary"] if label=="all" else windows(s,target)
        ids=sorted({q[0] for q in qs}|{2,target})
        views={i:s.views["ordinary"][i] for i in ids}
        ranking=service.query(s,restored,target-2,clocks[target-2],views,qs)
        if target==2:
            early_book=issued.Catalogue(initial.binary,[[i,v.encode(),legacy.states[i].chain,()]
                                                         for i,v in enumerate(initial.binary_views)])
            answer=[b"CAearly1",early_book.prove(ids),ranking]
            received,wire=detached("early",answer,requests=qs,retained=held)
            comparison=None
        else:
            ids=sorted(set(ids)|set(range(3,target+1))|{endpoint.index})
            offered=s.catalogues["ordinary"].prove(ids)
            answer=[b"CAgrow01",s.receipts["ordinary"].read_bytes(),s.signature,intervals,offered,seed_peaks,
                    phases[:target-2],ranking]
            received,wire=detached("resume",answer,requests=qs,retained=held)
            direct,_=native.build(s,qs)
            by_request={q[0] for q in qs}; requested_ids=sorted(by_request|{2,endpoint.index})
            catalogue=None if {2,endpoint.index}<=by_request else s.catalogues["ordinary"].prove(requested_ids)
            control=[b"CHplain1",answer[1],s.signature,intervals,catalogue,direct]
            checked,comparison=detached("native",control,requests=qs,retained=old_seed)
            require(checked[:2]==received[:2],"matched original native successor differs")
        expected=wanted(s,qs)
        require(received[:2]==[wire_digest(expected),sum(map(len,expected))],"genuine old windows differ")
        require(received[2]["root"]==service.contextual(clocks[target-2],archive.states[target-2]).hex(),
                "published adjacent state differs from independently checked semantic state")
        report["roles"][label]=dict(requests=len(qs),returned=received[1],answer=received[0],response=wire,
                                   matched_original_successor=comparison,rank_and_directory_bytes=len(caps.encode(ranking)),
                                   native=received[2])
        if label=="late":
            tests=[]
            def reject(name,call):
                try:
                    call()
                except (AssertionError,ValueError,IndexError,TypeError):
                    tests.append(name)
                else:
                    raise AssertionError("accepted "+name)
            def later_test(value,requests=qs):
                service.resume(trust,image(NATIVE),HOST,notes,sha256(held).digest(),held,requests,value)
            def begin_test(value):
                service.begin(trust,image(NATIVE),image(SEED),HOST,notes,2,20,value)
            bad=deepcopy(prior);bad[2].pop();reject("missing genuine early member",lambda:begin_test(bad))
            bad=caps.decode(caps.encode(prior));bad[2][0][2]=b"tampered"
            reject("substituted old group",lambda:begin_test(bad))
            bad=deepcopy(prior)
            bad[1][1]=(stock.AREA/"go20/cohort.receipt").read_bytes()
            bad[1][2]=verified_journal(HOST,image(NATIVE),s.receipts["ordinary"])
            bad[1][3]=s.signature
            reject("genuine retrospective Go20 under a Go144-only authority",lambda:begin_test(bad))
            bad=deepcopy(answer);bad[6][0][2][0]=0;reject("different clustering policy",lambda:later_test(bad))
            bad=deepcopy(answer);bad[6][0][2][1][0][1]=999;reject("wrong old slot",lambda:later_test(bad))
            bad=deepcopy(answer);bad[6][0][2][1][0][3]=None;bad[6][0][2][1][0][4]=bytes(32)
            reject("forged gap metadata",lambda:later_test(bad))
            bad=deepcopy(answer);bad[6][0][0]=bad[6][0][0][:-1];reject("omitted normalized source",lambda:later_test(bad))
            for i,label in enumerate(("different external signed history","false native issuance overlap","false raw prefix")):
                bad=caps.decode(caps.encode(answer));bad[3][i][0]=bytes(32);reject(label,lambda:later_test(bad))
            bad=deepcopy(answer);bad[7][1]=[None]*len(bad[7][1]);reject("false nonmember",lambda:later_test(bad))
            q=deepcopy(qs);q[-1][-1]=bytes(32);reject("wrong original mapping pin",lambda:later_test(answer,q))
            report["rejected"]=tests
    archive.close()
    (OUT/"checked.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:[v["requests"],v["returned"],v["response"],v["matched_original_successor"]]
                      for k,v in report["roles"].items()}))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",nargs="?",default="check",choices=("check","begin","early","resume","native"))
    mode=p.parse_args().mode
    if mode=="check":
        run()
    else:
        sys.stdout.buffer.write(caps.encode(cold(mode)))
