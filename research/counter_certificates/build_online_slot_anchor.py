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


def build(folder,target,toolchain,revision,*,binary="online_slot_checkpoint",policy=None):
    if binary not in ("online_slot_checkpoint","alphabetic_source","flat_sorted_source","alphabetic_ranges","sorted_edit_source","sorted_edit_raw","sorted_edit_edges","historical_layout_source","age_validity_source","age_validity_step","weighted_validity","omega_validity","core_validity","covering_history","causal_cover","seeded_causal_cover","causal_cover_seed","range_shape_source","run_position_source","pascal_source","successor_source"):
        raise ValueError("unknown committed source guest")
    if policy is None:
        policy="00"*32
    if len(policy)!=64 or bytes.fromhex(policy).hex()!=policy:
        raise ValueError("invalid source build parameter")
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
    # Git archive preserves historical mtimes. Cargo can otherwise reuse a newer
    # artifact from a different revision when both are unpacked under one target.
    target=target.resolve()/"by-revision"/commit
    rust=toolchain/"rust/bin/rustc"
    host=toolchain/"target/release/ct-semantic-host"
    os.environ["CARGO_NET_OFFLINE"]="true"
    sys.path.insert(0,str(vm))
    from build_recursion import compile_layer
    image=compile_layer("step",None,None,(rust,host),target,folder,policy,binary=binary)
    (folder/(binary+".id")).write_text(image+"\n")
    names=["Cargo.toml","Cargo.lock","step/Cargo.toml","checkpoint_carry.rs","checkpoint_hash.rs",
           "step/src/bin/monotone_graph/wire.rs"]
    names.extend(str(p.relative_to(vm)) for p in sorted((vm/"step/src/bin"/binary).glob("*.rs")))
    if binary in ("sorted_edit_edges","historical_layout_source","age_validity_source","age_validity_step","covering_history","causal_cover","seeded_causal_cover","causal_cover_seed"):
        names.extend("step/src/bin/sorted_edit_source/"+f for f in ("edit.rs","transition.rs"))
    if binary in ("age_validity_source","age_validity_step","covering_history","causal_cover","seeded_causal_cover"):
        names.append("step/src/bin/historical_layout_source/terms.rs")
    if binary in ("causal_cover","seeded_causal_cover","causal_cover_seed"):
        names.append("step/src/bin/covering_history/capacities.rs")
    if binary=="causal_cover_seed":
        names.append("step/src/bin/causal_cover/shape.rs")
    if binary=="seeded_causal_cover":
        names.extend("step/src/bin/causal_cover/"+f for f in ("shape.rs","engine.rs"))
    if binary in ("age_validity_step","weighted_validity","omega_validity"):
        names.append("step/src/age_geometry.rs")
    if binary in ("age_validity_source","age_validity_step","weighted_validity","omega_validity"):
        names.append("step/src/bin/covering_history/capacities.rs")
    report=dict(commit=commit,binary=binary,policy_parameter=policy,guest_image=image,sources={n:fingerprint(vm/n) for n in names},
                compiler=subprocess.check_output([rust,"-Vv"],text=True).strip(),
                cargo=subprocess.check_output(["cargo","-V"],text=True).strip(),
                host_sha256=fingerprint(host),prover_sha256=fingerprint(toolchain/"sdk/r0vm"),
                raw_elf_sha256=fingerprint(target/"riscv32im-risc0-zkvm-elf/release"/binary),
                packed=fingerprint(folder/(binary+".bin")))
    (folder/"fingerprints.json").write_text(json.dumps(report,sort_keys=True)+"\n")
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("target",type=Path)
    p.add_argument("--toolchain",type=Path,default=Path("tmp/ct-semantic-vm-2026-11-18"))
    p.add_argument("--revision",default="HEAD")
    p.add_argument("--binary",choices=("online_slot_checkpoint","alphabetic_source","flat_sorted_source","alphabetic_ranges","sorted_edit_source","sorted_edit_raw","sorted_edit_edges","historical_layout_source","age_validity_source","age_validity_step","weighted_validity","omega_validity","core_validity","covering_history","causal_cover","seeded_causal_cover","causal_cover_seed","range_shape_source","run_position_source","pascal_source","successor_source"),default="online_slot_checkpoint")
    p.add_argument("--policy-sha")
    args=p.parse_args()
    print(json.dumps(build(args.output.resolve(),args.target,args.toolchain,args.revision,binary=args.binary,policy=args.policy_sha),sort_keys=True))
