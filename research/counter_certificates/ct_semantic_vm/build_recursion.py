"""Build the two independently pinned transparent aggregation layers for the measured mapper."""

import argparse
import json
import os
from pathlib import Path
import subprocess

from build_guest import HERE


def compile_layer(name, child, variable, tools, target, out):
    rustc, host=tools
    machine='riscv32im-risc0-zkvm-elf'
    environment=dict(os.environ,RUSTC=str(rustc),CARGO_TARGET_DIR=str(target))
    environment[variable]=child
    environment['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']=(
        '-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"')
    executable='ct-semantic-'+name
    subprocess.run(['cargo','build','--locked','--release','--target',machine,'--manifest-path',HERE/'Cargo.toml',
                    '-p',executable,'--bin',executable],env=environment,check=True)
    elf=target/machine/'release'/executable
    return subprocess.check_output([host,'pack',elf,out/(name+'.bin')],text=True).strip()


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for field in ('rustc','host','target','output'):
        p.add_argument(field,type=Path)
    p.add_argument('--source-id',required=True)
    a=p.parse_args()
    if len(a.source_id)!=64 or bytes.fromhex(a.source_id).hex()!=a.source_id:
        raise ValueError('invalid trusted mapper image')
    a.output.mkdir(exist_ok=True,parents=True)
    shared=((a.rustc.resolve(),a.host.resolve()),a.target.resolve(),a.output.resolve())
    step=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared)
    chain=compile_layer('chain',step,'CT_STEP_IMAGE_ID',*shared)
    print(json.dumps(dict(source=a.source_id,step=step,chain=chain),sort_keys=True))
