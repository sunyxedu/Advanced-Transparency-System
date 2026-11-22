"""Measure exact-record and native transition-cache reuse on signed originals and alternate source cutoffs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from scoped_vm_wire import unpack_scope
from source_public_sample import load


def run(folder,root,original):
    scopes=root/"scoped-vm-source-2026-11-22/service"
    complete=set();local=set();n=0
    for app in ("ct","go","counter"):
        for file in (scopes/app).glob("*-?/parts/*.scope"):
            raw=file.read_bytes()
            meta,_,_=unpack_scope(raw)
            complete.add(sha256(raw).digest())
            # Deliberately ignore the status/port/cycle prefix to permit more matches.
            local.add(sha256(raw[8+len(meta):]).digest())
            n+=1
    samples={}
    for case,file,program in (("sabre","sabre8192.json",Path(__file__).resolve().parent/"ct_public_prefix.py"),
                              ("go","go49152.json",root/"streaming-source-2026-11-19/public-go")):
        sample=load((root/"checkpoint-boundaries-2026-11-19"/file).read_bytes(),program,case if case=="sabre" else None)
        assert sample.base==0
        samples[case]=dict(signed_raw_count=len(sample.rows),unique_full_records=len(set(sample.rows)),
                           novel_256_to_464=(len(set(sample.rows[256:464])-set(sample.rows[:256])) if case=="sabre" else None))
    keys={}
    tool=original/"target/release/source_transition_matches"
    for end in (448,464,480):
        path=original/"sabre/464" if end==464 else folder/f"capture-{end}"
        meta=json.loads((path/"capture.json").read_text())
        assert meta["old"]==256 and meta["new"]==end
        actual=subprocess.run([tool,path,"sealed" if end==464 else "execute"],capture_output=True,check=True)
        keys[end]=[json.loads(x) for x in actual.stdout.splitlines()]
        assert len(keys[end])==meta["segments"] and all(q["verified_stock"]==(end==464) for q in keys[end])
    stats={}
    for end in (448,480):
        a=keys[end]
        fields=("stock_claim","entering_native_root","page_values","page_values_and_recorded_reads")
        overlaps={k:[row["index"] for row in a if row[k] in {s[k] for s in keys[464]}] for k in fields}
        stats[end]=dict(new_segments=len(a),sealed_library=len(keys[464]),matches=overlaps)
    return dict(signed_samples=samples,original_scoped_segments=n,
                repeated_full_scope=n-len(complete),repeated_pages_plus_tape_after_port_erasure=n-len(local),
                other_native_cutoffs=stats)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--root",type=Path,default=Path("tmp"))
    p.add_argument("--folder",type=Path,default=Path("tmp/source-transition-reuse-2026-11-22"))
    p.add_argument("--original",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    a=p.parse_args();print(json.dumps(run(a.folder,a.root,a.original),sort_keys=True))
