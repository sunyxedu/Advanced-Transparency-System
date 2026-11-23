"""Independently build and run the conventional whole-row projection receipt with the pinned SDK."""

import json
import os
from pathlib import Path
import shutil
import subprocess
from time import perf_counter

VM=Path(__file__).resolve().parent/'ct_semantic_vm'
SDK=Path('tmp/ct-semantic-vm-2026-11-18').resolve()
HOST=SDK/'target/release/ct-semantic-host'
PINNED_RUSTC=SDK/'rust/bin/rustc'
ROOT=Path('tmp/raw-row-projection-2026-11-23')
IMAGE=ROOT/'approved.bin'
ID=ROOT/'approved.id'
PAGE_ID=ROOT/'pages.id'


def build(pages=False):
    crate=(ROOT/('guest-pages' if pages else 'guest')).resolve();(crate/'src').mkdir(exist_ok=True,parents=True)
    manifest='''[package]
name="raw-row-projection"
version="0.1.0"
edition="2021"
[dependencies]
risc0-zkvm = { version="=3.1.0", default-features=false, features=["std"] }
[workspace]
[profile.release]
opt-level=3
panic="abort"
'''
    name='raw-row-pages' if pages else 'raw-row-projection'
    (crate/'Cargo.toml').write_text(manifest.replace('raw-row-projection',name))
    shutil.copyfile(VM/'Cargo.lock',crate/'Cargo.lock')
    shutil.copyfile(VM/'diagnostics'/('raw_row_pages.rs' if pages else 'raw_row_projection.rs'),crate/'src/main.rs')
    target=(ROOT/'target').resolve();machine='riscv32im-risc0-zkvm-elf'
    e=dict(os.environ,RUSTC=str(PINNED_RUSTC),CARGO_TARGET_DIR=str(target),CARGO_BUILD_JOBS='4')
    e['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    subprocess.run(['cargo','build','--offline','--release','--target',machine,'--manifest-path',crate/'Cargo.toml'],check=True,env=e)
    ident=subprocess.check_output([HOST,'pack',target/machine/'release'/name,ROOT/'pages.bin' if pages else IMAGE],text=True).strip()
    (PAGE_ID if pages else ID).write_text(ident+'\n');print(ident,flush=True)


def run(job,mode,pages=False):
    e=dict(os.environ,RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'),RAYON_NUM_THREADS=os.environ.get('ROW_PROJECTION_THREADS','10'))
    e.pop('RISC0_DEV_MODE',None)
    image=ROOT/'pages.bin' if pages else IMAGE;approved=(PAGE_ID if pages else ID).read_text().strip()
    if mode=='execute':cmd=[HOST,mode,image,job,job.with_suffix('.executed')]
    elif mode=='prove':cmd=[HOST,mode,image,job,job.with_suffix('.receipt'),'succinct']
    else:cmd=[HOST,'verify',approved,job.with_suffix('.receipt'),job.with_suffix('.verified')]
    start=perf_counter();proc=subprocess.run(cmd,env=e,text=True,capture_output=True)
    metadata=dict(mode=mode,seconds=perf_counter()-start,image=approved,returncode=proc.returncode,
                  stdout=proc.stdout,stderr=proc.stderr)
    job.with_suffix('.'+mode+'.json').write_text(json.dumps(metadata,indent=2)+'\n')
    if proc.returncode:raise RuntimeError(proc.stdout+proc.stderr)
    if mode!='prove':
        checked=job.with_suffix('.executed' if mode=='execute' else '.verified').read_bytes()
        assert checked==job.with_suffix('.journal').read_bytes()
    print(proc.stdout,metadata['seconds'],flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=('build','execute','prove','verify'))
    p.add_argument('job',nargs='?',type=Path);p.add_argument('--pages',action='store_true');a=p.parse_args()
    if a.mode=='build':build(a.pages)
    else:run(a.job,a.mode,a.pages)
