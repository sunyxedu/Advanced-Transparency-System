"""Build and run the independently installed transparent proof of omitted native SHA-256 blocks."""

import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from hashlib import sha256
from raw_sha_opening import ROOT

VM=Path(__file__).resolve().parent/'ct_semantic_vm'
SDK=Path('tmp/ct-semantic-vm-2026-11-18').resolve()
HOST=SDK/'target/release/ct-semantic-host'
PINNED_RUSTC=SDK/'rust/bin/rustc'
ARTIFACT=ROOT/'raw-gap.bin'


def build(*,pages=False,spans=False):
    name='raw-span' if spans else 'raw-gap-pages' if pages else 'raw-gap'
    target=(ROOT/'rv-target').resolve()
    crate=(ROOT/('span-guest' if spans else 'page-guest' if pages else 'guest')).resolve();(crate/'src').mkdir(parents=True,exist_ok=True)
    manifest='''[package]
name="raw-gap-audit"
version="0.1.0"
edition="2021"
[dependencies]
risc0-zkvm = { version="=3.1.0", default-features=false, features=["std"] }
[workspace]
[profile.release]
opt-level=3
panic="abort"
'''
    if pages or spans:
        manifest=manifest.replace('name="raw-gap-audit"',f'name="{name}"').replace('[workspace]','risc0-zkvm-platform={version="=2.2.3",default-features=false}\n[workspace]')
    (crate/'Cargo.toml').write_text(manifest)
    shutil.copyfile(VM/'Cargo.lock',crate/'Cargo.lock')
    shutil.copyfile(VM/'diagnostics'/('raw_span_guest.rs' if spans else 'raw_gap_pages.rs' if pages else 'raw_gap_guest.rs'),crate/'src/main.rs')
    machine='riscv32im-risc0-zkvm-elf'
    e=dict(os.environ,RUSTC=str(PINNED_RUSTC),CARGO_TARGET_DIR=str(target))
    e['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    subprocess.run(['cargo','build','--offline','--release','--target',machine,'--manifest-path',crate/'Cargo.toml'],env=e,check=True)
    elf=target/machine/'release'/(name if pages or spans else 'raw-gap-audit')
    image=subprocess.check_output([HOST,'pack',elf,ROOT/(name+'.bin')],text=True).strip()
    (ROOT/(name+'.id')).write_text(image+'\n')
    print(image,flush=True)


def run(job,mode='execute',*,pages=False,spans=False):
    name='raw-span' if spans else 'raw-gap-pages' if pages else 'raw-gap'
    artifact=ROOT/(name+'.bin')
    e=dict(os.environ,RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'),RAYON_NUM_THREADS='10')
    e.pop('RISC0_DEV_MODE',None)
    if mode=='execute':
        dest=job.with_suffix('.executed')
        cmd=[HOST,mode,artifact,job,dest]
    elif mode=='prove':
        dest=job.with_suffix('.receipt')
        cmd=[HOST,mode,artifact,job,dest,'succinct']
    else:
        dest=job.with_suffix('.verified')
        cmd=[HOST,'verify',(ROOT/(name+'.id')).read_text().strip(),job.with_suffix('.receipt'),dest]
    result=subprocess.run(cmd,env=e,check=True,capture_output=True,text=True)
    print(result.stdout,flush=True)
    if mode!='prove':assert dest.read_bytes()==job.with_suffix('.journal').read_bytes()
    return result.stdout


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=('build','execute','prove','verify'))
    p.add_argument('job',nargs='?',type=Path)
    p.add_argument('--pages',action='store_true')
    p.add_argument('--spans',action='store_true')
    a=p.parse_args()
    if a.mode=='build':build(pages=a.pages,spans=a.spans)
    else:run(a.job,a.mode,pages=a.pages,spans=a.spans)
