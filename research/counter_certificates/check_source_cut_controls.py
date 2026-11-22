"""Rebuild a projected native source, reject altered evidence and execute an equally scoped raw-genesis comparator."""

import argparse
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import perf_counter

from check_ct_certified_service import policy
from check_derived_source_cut import pack,unpack
from check_extension_crossover import brotli_bytes
import checkpoint_manifest as manifests
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import fork_checkpoint
from original_extension_indexes import build_case
from rank_page_cover import Directory
import shared_window_genesis as genesis
import shared_window_genesis_head as head
import source_cut_native as native


def rebuild(base,root,revision):
    rev=subprocess.check_output(["git","rev-parse",revision+"^{commit}"],text=True).strip()
    component=Path("research/counter_certificates/ct_semantic_vm")
    snap=subprocess.check_output(["git","archive",rev,component])
    tree=base/("rebuild-"+rev[:12]);tree.mkdir(parents=True,exist_ok=True)
    with tarfile.open(fileobj=BytesIO(snap)) as archive:
        archive.extractall(tree,filter="data")
    sys.path.insert(0,str((tree/component).resolve()))
    os.environ["CARGO_NET_OFFLINE"]="true"
    from build_recursion import compile_layer
    where=tree/"image";where.mkdir(exist_ok=True)
    tc=(root/"ct-semantic-vm-2026-11-18").resolve()
    image=compile_layer("step",None,None,(tc/"rust/bin/rustc",tc/"target/release/ct-semantic-host"),
                        tree.resolve()/"target",where.resolve(),"00"*32,binary="source_cut_projection")
    assert image==(base/"source_cut_projection.id").read_text().strip()
    q=where/"source_cut_projection.bin"
    assert q.read_bytes()==(base/q.name).read_bytes()
    return dict(revision=rev,approved_source_projection_image=image,guest_sha256=sha256(q.read_bytes()).hexdigest())


def compare(case,end,cut,base,root):
    where=base/f"native-{case}-{cut}"
    d=build_case(case,end,root=root)
    wire=(where/"cold.wire").read_bytes()
    image=(base/"source_cut_projection.id").read_text().strip()
    authenticated=native.cold(case,cut,wire,image,root)
    assert authenticated["parent_end"]==end
    fixed=head.prove(d.trust.origin,d.signature,d.tree,cut,d.notes)
    standard,_=genesis.pack(fixed,d.raw[:cut],None)
    compressed=min((b"GRB"+bytes([i])+brotli_bytes(caps.encode([fixed,genesis.record_tape(d.raw[:cut],i),None]),compress=True)
                    for i in range(3)),key=len)
    encoded=min((standard,compressed),key=len)
    (where/"direct-signed.wire").write_bytes(encoded)
    begin=perf_counter()
    decoded=(genesis.TAG+encoded[3:4]+brotli_bytes(encoded[4:],compress=False)) if encoded[:3]==b"GRB" else encoded
    claim,rows,wasm=genesis.unpack(decoded,cut)
    assert wasm is None
    tree=Directory(TreeHash,True)
    for raw in rows:
        tree.append_leaf(TreeHash.leaf(raw))
    signed_size,_,_=head.read(d.trust.origin,tree.at(cut),claim,d.notes)
    chain=fork_checkpoint.EMPTY_CHAIN;before=0
    calendar=[p.size for p in d.views["ordinary"][1:] if p.size<cut]+[cut]
    reader_time=perf_counter()
    with policy(d.reader,d.wasm,d.trust.policy) as mapper:
        for e in calendar:
            records=rows[before:e]
            keys=mapper(records)
            m,_=manifests.make(d.trust.policy,before,records,keys)
            chain=fork_checkpoint.append(chain,m.statement());before=e
    expected=fork_checkpoint.source_journal(d.trust.policy,cut,len(calendar),chain)
    assert expected.hex()==authenticated["derived_journal"] and tree.at(cut).root.hex()==authenticated["derived_raw"]
    elapsed=perf_counter()
    return dict(terminal=cut,issued_ancestor=end,direct_zstd=len(standard),direct_brotli=len(compressed),
                certified_cold_bytes=len(wire),returned_normalized_journal=expected.hex(),signed_size=signed_size,
                direct_semantic_seconds=elapsed-reader_time,complete_direct_seconds=elapsed-begin,
                raw_bytes=sum(map(len,rows)),records=len(rows),calendar=calendar)


def negatives(case,end,cut,base,root):
    where=base/f"native-{case}-{cut}"
    trust,_,host,_=native.pinned(case,root)
    guest=base/"source_cut_projection.bin";image=(base/"source_cut_projection.id").read_text().strip()
    data=(where/"input").read_bytes();wire=(where/"cold.wire").read_bytes()
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve()));env.pop("RISC0_DEV_MODE",None)
    result={}
    with TemporaryDirectory() as tmp:
        q=Path(tmp)
        def execute(label,value,parent):
            (q/"data").write_bytes(value)
            out=subprocess.run([host,"execute",guest,q/"data",q/"journal",parent],env=env,capture_output=True)
            assert out.returncode!=0
            result[label]=True
        execute("changed-original-preimage",data[:-1]+bytes([data[-1]^1]),where/"parent.receipt")
        execute("surplus-input",data+b"x",where/"parent.receipt")
        previous=Path("tmp/large-original-source-2026-11-22")/case/"256/published/5/source.receipt"
        if case=="sabre" and end==464:
            execute("wrong-genuine-earlier-parent",data,previous)
        for label,at,program,packet in (("wrong-target-cut",cut-1,image,wire),("wrong-program",cut,trust.raw_image.hex(),wire)):
            try:
                native.cold(case,at,packet,program,root)
            except (ValueError,subprocess.CalledProcessError):
                result[label]=True
            else:raise AssertionError(label)
        corrupt=deepcopy(unpack(wire));corrupt[2][2]=bytes(32)
        try:
            native.cold(case,cut,pack(corrupt),image,root)
        except (ValueError,subprocess.CalledProcessError):
            result["different-official-source-root"]=True
        else:raise AssertionError("stale signed attachment")
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("action",choices=("rebuild","negative","compare"))
    p.add_argument("--case",choices=("sabre","go"),default="sabre");p.add_argument("--end",type=int,default=464)
    p.add_argument("--cut",type=int,default=448);p.add_argument("--revision",default="HEAD")
    p.add_argument("--base",type=Path,default=Path("tmp/source-transition-reuse-2026-11-22"));p.add_argument("--root",type=Path,default=Path("tmp"));a=p.parse_args()
    result=rebuild(a.base,a.root,a.revision) if a.action=="rebuild" else (negatives if a.action=="negative" else compare)(a.case,a.end,a.cut,a.base,a.root)
    print(json.dumps(result,sort_keys=True))
