"""Build, independently execute and optionally stock-prove the conditional emitter feed relation."""

from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from time import perf_counter

from build_raw_row_projection import HOST,PINNED_RUSTC,SDK,VM,ROOT as COMMON

ROOT=Path('tmp/emitter-feed-2026-11-23')
IMAGE=ROOT/'approved.bin'
ID=ROOT/'approved.id'


def locations(sparse):
    area=ROOT/'sparse' if sparse else ROOT
    return area,area/'approved.bin',area/'approved.id'


def build(sparse=False):
    area,image_file,id_file=locations(sparse)
    crate=(area/'crate').resolve();(crate/'src').mkdir(parents=True,exist_ok=True)
    (crate/'Cargo.toml').write_text('[package]\nname="emitter-feed"\nversion="0.1.0"\nedition="2021"\n'
        '[workspace]\n[dependencies]\nrisc0-zkvm={version="=3.1.0",default-features=false,features=["std"]}\n'
        '[profile.release]\nopt-level=3\npanic="abort"\n[features]\nsparse=[]\n')
    shutil.copyfile(VM/'Cargo.lock',crate/'Cargo.lock')
    shutil.copyfile(VM/'diagnostics/emitter_feed.rs',crate/'src/main.rs')
    shutil.copyfile(VM/'diagnostics/emitter_feed_sparse.rs',crate/'src/sparse.rs')
    target=(COMMON/'target').resolve();machine='riscv32im-risc0-zkvm-elf'
    env={**os.environ,'RUSTC':str(PINNED_RUSTC),'CARGO_TARGET_DIR':str(target),'CARGO_BUILD_JOBS':'4'}
    env['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    cmd=['cargo','build','--offline','--release','--target',machine,'--manifest-path',crate/'Cargo.toml']
    subprocess.run(cmd+(['--features','sparse'] if sparse else []),env=env,check=True)
    image=subprocess.check_output([HOST,'pack',target/machine/'release/emitter-feed',image_file],text=True).strip()
    id_file.write_text(image+'\n')
    return image


def run(job,mode,sparse=False):
    _,image_file,id_file=locations(sparse)
    env={**os.environ,'RISC0_SERVER_PATH':str(SDK/'sdk/r0vm'),'RAYON_NUM_THREADS':'8'}
    env.pop('RISC0_DEV_MODE',None)
    out=job.with_suffix('.'+{'execute':'executed','prove':'receipt','verify':'verified'}[mode])
    if mode=='execute':cmd=[HOST,mode,image_file,job,out]
    elif mode=='prove':cmd=[HOST,mode,image_file,job,out,'succinct']
    else:cmd=[HOST,'verify',id_file.read_text().strip(),job.with_suffix('.receipt'),out]
    start=perf_counter();p=subprocess.run(cmd,env=env,capture_output=True,text=True)
    report=dict(seconds=perf_counter()-start,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr,
                input_sha256=sha256(job.read_bytes()).hexdigest())
    job.with_suffix('.'+mode+'.json').write_text(json.dumps(report,indent=2)+'\n')
    if p.returncode:raise RuntimeError(p.stdout+p.stderr)
    if mode!='prove':assert out.read_bytes()==job.with_suffix('.journal').read_bytes()
    return report


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('build','execute','prove','verify'))
    p.add_argument('job',type=Path,nargs='?');p.add_argument('--sparse',action='store_true');a=p.parse_args()
    print(build(a.sparse) if a.action=='build' else run(a.job,a.action,a.sparse))
