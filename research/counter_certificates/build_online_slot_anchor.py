"""Build the approved slot anchor from a separate committed snapshot and independently fingerprint its inputs."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile


def fingerprint(path):
    value=sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1<<20),b""):
            value.update(block)
    return value.hexdigest()


def build(folder,target,toolchain,revision):
    repo=Path(__file__).resolve().parents[2]
    component="research/counter_certificates/ct_semantic_vm"
    commit=subprocess.check_output(["git","rev-parse",revision+"^{commit}"],cwd=repo,text=True).strip()
    snapshot=subprocess.check_output(["git","archive",commit,component],cwd=repo)
    folder.mkdir(exist_ok=True,parents=True)
    copy=folder/("checkout-"+commit[:12])
    copy.mkdir(exist_ok=True)
    with tarfile.open(fileobj=BytesIO(snapshot)) as tar:
        tar.extractall(copy,filter="data")
    vm=copy/component
    toolchain=toolchain.resolve()
    target=target.resolve()
    rust=toolchain/"rust/bin/rustc"
    host=toolchain/"target/release/ct-semantic-host"
    os.environ["CARGO_NET_OFFLINE"]="true"
    sys.path.insert(0,str(vm))
    from build_recursion import compile_layer
    image=compile_layer("step",None,None,(rust,host),target,folder,"00"*32,binary="online_slot_checkpoint")
    (folder/"online_slot_checkpoint.id").write_text(image+"\n")
    names=["Cargo.toml","Cargo.lock","step/Cargo.toml","checkpoint_carry.rs","checkpoint_hash.rs",
           "step/src/bin/monotone_graph/wire.rs"]
    names.extend(str(p.relative_to(vm)) for p in sorted((vm/"step/src/bin/online_slot_checkpoint").glob("*.rs")))
    report=dict(commit=commit,guest_image=image,sources={n:fingerprint(vm/n) for n in names},
                compiler=subprocess.check_output([rust,"-Vv"],text=True).strip(),
                cargo=subprocess.check_output(["cargo","-V"],text=True).strip(),
                host_sha256=fingerprint(host),prover_sha256=fingerprint(toolchain/"sdk/r0vm"),
                raw_elf_sha256=fingerprint(target/"riscv32im-risc0-zkvm-elf/release/online_slot_checkpoint"),
                packed=fingerprint(folder/"online_slot_checkpoint.bin"))
    (folder/"fingerprints.json").write_text(json.dumps(report,sort_keys=True)+"\n")
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("target",type=Path)
    p.add_argument("--toolchain",type=Path,default=Path("tmp/ct-semantic-vm-2026-11-18"))
    p.add_argument("--revision",default="HEAD")
    args=p.parse_args()
    print(json.dumps(build(args.output.resolve(),args.target,args.toolchain,args.revision),sort_keys=True))
