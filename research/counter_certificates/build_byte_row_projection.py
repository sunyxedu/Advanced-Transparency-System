"""Produce and stock-verify the original-byte projection and exclusion statement."""

from pathlib import Path
import argparse
import json
import os
import shutil
import subprocess
from time import perf_counter

from build_raw_row_projection import HOST, PINNED_RUSTC, SDK, VM, ROOT as BLOCK_ROOT


ROOT = Path('tmp/byte-row-projection-2026-11-23')
ID = ROOT/'approved.id'
IMAGE = ROOT/'approved.bin'


def build():
    crate=(ROOT/'guest').resolve();(crate/'src').mkdir(parents=True,exist_ok=True)
    manifest='''[package]
name="byte-row-pages"
version="0.1.0"
edition="2021"
[workspace]
[dependencies]
risc0-zkvm={version="=3.1.0",default-features=false,features=["std"]}
[profile.release]
opt-level=3
panic="abort"
'''
    (crate/'Cargo.toml').write_text(manifest);shutil.copyfile(VM/'Cargo.lock',crate/'Cargo.lock')
    shutil.copyfile(VM/'diagnostics/byte_row_pages.rs',crate/'src/main.rs')
    target=(BLOCK_ROOT/'target').resolve();machine='riscv32im-risc0-zkvm-elf'
    e=dict(os.environ,RUSTC=str(PINNED_RUSTC),CARGO_TARGET_DIR=str(target),CARGO_BUILD_JOBS='4')
    e['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    subprocess.run(['cargo','build','--offline','--release','--target',machine,'--manifest-path',crate/'Cargo.toml'],env=e,check=True)
    ident=subprocess.check_output([HOST,'pack',target/machine/'release/byte-row-pages',IMAGE],text=True).strip()
    ID.write_text(ident+'\n');print(ident,flush=True)


def run(job,mode):
    e=dict(os.environ,RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'),RAYON_NUM_THREADS=os.environ.get('BYTE_ROW_THREADS','8'))
    e.pop('RISC0_DEV_MODE',None);ident=ID.read_text().strip()
    if mode=='execute':cmd=[HOST,mode,IMAGE,job,job.with_suffix('.executed')]
    elif mode=='prove':cmd=[HOST,mode,IMAGE,job,job.with_suffix('.receipt'),'succinct']
    else:cmd=[HOST,'verify',ident,job.with_suffix('.receipt'),job.with_suffix('.verified')]
    start=perf_counter();p=subprocess.run(cmd,env=e,capture_output=True,text=True);seconds=perf_counter()-start
    job.with_suffix('.'+mode+'.json').write_text(json.dumps(dict(seconds=seconds,returncode=p.returncode,
                image=ident,stdout=p.stdout,stderr=p.stderr),indent=2)+'\n')
    if p.returncode:raise RuntimeError(p.stdout+p.stderr)
    if mode!='prove':assert job.with_suffix('.executed' if mode=='execute' else '.verified').read_bytes()==job.with_suffix('.journal').read_bytes()
    print(p.stdout,seconds,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=('build','execute','prove','verify'))
    p.add_argument('job',type=Path,nargs='?');a=p.parse_args();build() if a.mode=='build' else run(a.job,a.mode)
