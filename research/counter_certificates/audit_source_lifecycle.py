"""Audit compatibility, rejection controls, and actual resource charges for the original-source continuations."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

import checkpoint_manifest as cm
from check_ct_certified_service import policy
from check_source_extension import openings,pinned
import external_prefix_caps as caps
import fork_checkpoint as fork
from monotone_graph import Reader
import shared_manifest_source as src
from source_key_classes import partition,source_input
from source_public_sample import load


def cost(case,n,folder,root):
    from check_source_extension import verified
    d=folder/case/str(n)
    receipt=verified(case,n,"seal",folder,root)
    planned=json.loads((d/"capture.json").read_text())
    final=json.loads((d/"final.json").read_text())
    m,r=planned["segments"],planned["old_forest_roots"]
    leaves=[json.loads(row) for file in d.glob("worker-*.jsonl") for row in file.read_text().splitlines() if row.strip()]
    measured=[v for v in leaves if "prove_and_lift_seconds" in v]
    assert sorted(v["index"] for v in measured)==list(range(m))
    ranges={}
    for file in d.glob("*range-*-*.json"):
        if file.stat().st_size:
            v=json.loads(file.read_text())
            if "join_seconds" in v:
                key=v["start"],v["width"]
                assert key not in ranges or ranges[key]==v
                ranges[key]=v
    required=m+r-1
    assert len(ranges)==final["prejoined_hash_proofs"] and len(ranges)+final["joins"]==required==final["total_new_joins"]
    pub=d/"published"/str(final["epoch"])/"source.receipt"
    bytes_in=lambda pattern:sum(file.stat().st_size for file in d.glob(pattern))
    times=[(d/f"{i:05}.lock").stat().st_mtime for i in range(m)]
    return dict(case=case,end=n,stock_receipt_sha256=receipt["receipt_sha256"],stock_receipt_bytes=pub.stat().st_size,
                retained_snapshot_bytes=(d/"published/snapshot.bin").stat().st_size,prior_segments=planned["certified_prior_segments"],
                prior_peaks=r,new_native_proofs=m,persistent_new_segments=planned["retained"],required_new_joins=required,
                user_cycles=planned["cycles"],paging_cycles=planned["paging_cycles"],published_epochs=final["epoch"],
                detached_signed_size=receipt["original_signed_size"],new_segment_input_bytes=bytes_in("[0-9]*.segment"),
                intermediate_leaf_proof_bytes=bytes_in("[0-9]*.lifted"),intermediate_range_proof_bytes=bytes_in("range-*.lifted"),
                restore_seconds=planned["restore_verify_seconds"],execute_and_replay_seconds=planned["execute_and_replay_seconds"],
                sum_worker_wall_seconds=sum(v["prove_and_lift_seconds"] for v in measured),
                sum_range_wall_seconds=sum(v["join_seconds"] for v in ranges.values()),final_verify_and_join_seconds=final["join_and_verify_seconds"],
                first_worker_to_publication_seconds=pub.stat().st_mtime-min(times))


def restart(case,n,folder,root):
    trust,program,host,notes=pinned(case,root)
    dest=folder/case/str(n)
    declared=dest/"published"
    where=dest/"reopen"
    where.mkdir(exist_ok=True)
    first=fork.EMPTY_CHAIN
    old=[]
    r=Reader((dest/"normalized").read_bytes())
    assert r.take(8)==src.TAG
    base=0
    while r.at<len(r.data):
        m=src._payload(r,trust.policy,base,r.number(4),r.number(4))
        old.append(m)
        first=fork.append(first,m.statement())
        base+=m.count
    assert base==n
    receipt=declared/str(len(old))/"source.receipt"
    assert host.is_file()
    from ct_semantic_index import verified_journal
    assert verified_journal(host,trust.raw_image.hex(),receipt)==fork.source_journal(trust.policy,n,len(old),first)
    # All writes, including the stock host's advisory lock, go into a new mirror.
    checkpoint=where/"seed"
    checkpoint.mkdir(exist_ok=True)
    mapped=checkpoint/str(len(old))
    mapped.mkdir(exist_ok=True)
    shutil.copyfile(receipt,mapped/"source.receipt")
    shutil.copyfile(declared/"snapshot.bin",checkpoint/"snapshot.bin")
    signed=root/"checkpoint-boundaries-2026-11-19"/("sabre8192.json" if case=="sabre" else "go49152.json")
    sample=load(signed.read_bytes(),Path(__file__).resolve().parent/"ct_public_prefix.py" if case=="sabre" else notes,
                "sabre" if case=="sabre" else None)
    abi=root/"ct-semantic-vm-2026-11-18"
    wasm=root/"typed-belt-argument-2026-11-18/ct-golden.wasm" if case=="sabre" else abi/"sumdb.wasm"
    with policy(abi/"reader-policy",wasm,trust.policy) as project:
        for m in old:
            project(sample.slice(m.base,m.base+m.count))
        raw=sample.slice(n,n+1)
        names=project(raw)
    next_frame,_=cm.make(trust.policy,n,raw,names)
    (where/"one.input").write_bytes(source_input(n,raw,partition(names)))
    (where/"one.manifest").write_bytes(next_frame.statement())
    f=(program.parent/"marker").read_text().strip()
    native=abi/"target/release/ct-semantic-continuation"
    env=dict(os.environ,RAYON_NUM_THREADS="2")
    probe=subprocess.run([native,"fork-prove",program,f,"19",checkpoint],input=b"",env=env,capture_output=True,check=True)
    assert not probe.stdout
    p=subprocess.run([folder/"target/release/source_proof_parts","measure",program,f,"19",checkpoint,
                      where/"one.input",where/"one.manifest",where],env=env,capture_output=True,check=True)
    run=json.loads(p.stdout)
    assert bytes.fromhex(run["journal"])==fork.source_journal(trust.policy,n+1,len(old)+1,fork.append(first,next_frame.statement()))
    assert (checkpoint/"snapshot.bin").read_bytes()==(declared/"snapshot.bin").read_bytes()
    return dict(case=case,target=n,restored_native_checkpoint=True,one_more_source_record_executed=True,
                additional_halted_source_proof=False,measured=run,
                published_snapshot_sha256=sha256((declared/"snapshot.bin").read_bytes()).hexdigest())


def negative(case,n,folder,root):
    trust,program,_,_=pinned(case,root)
    hybrid=folder/("hybrid-"+case+str(n))
    other=folder/("hybrid-go144" if case=="sabre" else "hybrid-sabre256")
    names=("single-prefix.bin","memory.delta","expected.journal","private.tape")
    tool=folder/"target/release/source_hybrid_replay"
    def checked(place,image):
        return subprocess.run([tool,"verify-one",image,program,"19","80000000000",place],
                              env=dict(os.environ,RAYON_NUM_THREADS="2"),capture_output=True)
    failures={}
    for bad in ("image","prefix","word","source","extra-delta","truncated-delta"):
        with TemporaryDirectory() as temporary:
            tmp=Path(temporary)
            for key in names:
                shutil.copyfile(hybrid/key,tmp/key)
            image=trust.raw_image.hex()
            if bad=="image":
                image="00"*32
            elif bad=="prefix":
                shutil.copyfile(other/"single-prefix.bin",tmp/"single-prefix.bin")
            elif bad=="source":
                path=tmp/"expected.journal"
                data=bytearray(path.read_bytes());data[-1]^=1;path.write_bytes(data)
            else:
                path=tmp/"memory.delta";data=bytearray(path.read_bytes())
                if bad=="word":data[-1]^=1
                elif bad=="extra-delta":data.append(0)
                else:data.pop()
                path.write_bytes(data)
            result=checked(tmp,image)
            assert result.returncode!=0,bad
            failures[bad]=result.stderr.decode(errors="replace").strip().splitlines()[-1]
    dest=folder/case/str(n)
    with TemporaryDirectory() as temporary:
        tmp=Path(temporary)
        for name in ("plan.bin","00000.segment"):
            shutil.copyfile(dest/name,tmp/name)
        shutil.copyfile(dest/"00001.lifted",tmp/"00000.lifted")
        result=subprocess.run([folder/"target/release/source_proof_parts","worker",tmp,"0"],
                              env=dict(os.environ,RAYON_NUM_THREADS="2"),capture_output=True)
        assert result.returncode!=0 and b"another original segment" in result.stderr
        failures["transplanted-worker-proof"]=result.stderr.decode().strip()
    return failures


def large_go(folder,root):
    import checkpoint_service as service
    import nested_binary_control as native_index
    import nested_postings as posting
    trust,_,_,notes=pinned("go",root)
    original=root/"go-scaled-direct-2026-11-22"
    input_=folder/"hybrid/go/49152"
    cold_result=json.loads((folder/"hybrid-go49152/complete-one.json").read_bytes())
    assert not cold_result["sealed"] and cold_result["native"]["from_one_proof"]
    verified_journal=bytes.fromhex(cold_result["native"]["execution"]["journal"])
    table=(input_/"normalized").read_bytes()
    stats,observed=openings(trust,verified_journal,table,caps.decode((input_/"signed").read_bytes()),notes)
    rows=load((root/"checkpoint-boundaries-2026-11-19/go49152.json").read_bytes(),notes)
    wasm=(original/"wasm-labels.cbor").read_bytes()
    native=(original/"native-labels.cbor").read_bytes()
    assert wasm==native
    labels=caps.decode(wasm)
    assert len(labels)==stats["size"]
    frames=[]
    base=0
    for _,end,raw,_ in observed:
        m,_=cm.make(trust.policy,base,rows.slice(base,end),labels[base:end])
        assert rows.tree.at(end).root==raw
        frames.append(m);base=end
    assert src.encode(frames)==table
    # This is specifically the large BI experiment. The pinned 10-bit BG2 profile bounds *group*
    # events to fewer than 1,024, whereas this trace contains 10,200; do not widen its namespace.
    ordinary=native_index.Archive(joint_only=True)
    rebuilt=[service.genesis(4)]
    group_total=0
    first_excess=None
    for m,(i,size,raw,_) in zip(frames,observed,strict=True):
        ordinary.add(tuple((k,posting.Node(ref)) for k,ref in m.rows),referenced_cut=True)
        rebuilt.append(service.State(size,raw,ordinary.joint.root))
        group_total+=len(m.rows)
        if group_total>=trust.rules().stride and first_excess is None:
            first_excess=(i,size,group_total)
    original_views=[service.State.decode(v) for v in caps.decode((original/"views.cbor").read_bytes())]
    assert rebuilt==original_views
    held=[service.State.decode(v) for v in caps.decode((original/"certified-views.cbor").read_bytes())]
    assert original_views[:len(held)]==held and [v.size for v in held]==[0,16,20,128]
    return dict(exact_original_isa_input=True,source_records=stats["size"],matching_native_bi_states=len(original_views),
                physically_preexisting_issuer_views=len(held),experimental_added_views=len(original_views)-len(held),
                native_and_wasm_label_sequence_sha256=sha256(wasm).hexdigest(),normalized_sha256=sha256(table).hexdigest(),
                source_terminal_journal_sha256=sha256(verified_journal).hexdigest(),terminal_mapping=rebuilt[-1].mapping.hex(),
                original_bg2_exclusive_event_limit=trust.rules().stride,first_bg2_domain_excess=first_excess)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("restart","negative","cost","large-go"))
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("end",type=int)
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    p.add_argument("--root",type=Path,default=Path("tmp"))
    a=p.parse_args()
    regular={"restart":restart,"negative":negative,"cost":cost}
    result=large_go(a.folder,a.root) if a.action=="large-go" else regular[a.action](a.case,a.end,a.folder,a.root)
    print(json.dumps(result,sort_keys=True))
