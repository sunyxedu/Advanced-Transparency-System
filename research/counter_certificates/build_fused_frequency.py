"""Build a raw-to-frequency source from an isolated revision and the actual pinned policy runtime."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from build_ordered_catalog_source import VM


AREA=Path('tmp/fused-frequency-2026-11-25').resolve()
SCRATCH=Path('/dev/shm/ats-fused-frequency')
RUNTIME=Path('tmp/ct-semantic-vm-2026-11-18').resolve()
HOST=RUNTIME/'target/release/ct-semantic-host'


def build_in(vm,case,out,target,rev):
    sys.path.insert(0,str(vm))
    from build_guest import build,compact_image
    out.mkdir(exist_ok=True,parents=True)
    os.environ['CARGO_NET_OFFLINE']='true'
    rustc=RUNTIME/'rust/bin/rustc'
    if case=='wasmi':
        binary='frequency_fused_interpreter'
        env=dict(os.environ,RUSTC=str(rustc),CARGO_TARGET_DIR=str(target))
        machine='riscv32im-risc0-zkvm-elf'
        env['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
        subprocess.run(['cargo','build','--locked','--release','--target',machine,'--manifest-path',
                        vm/'policy_runtime/Cargo.toml','--features','stack-sha','--bin',binary],env=env,check=True)
        elf=target/machine/'release'/binary
        compact=out/'compact.elf';compact_image(elf,compact)
        image=subprocess.check_output([HOST,'pack',compact,out/'program.bin'],text=True).strip()
        (out/'source.id').write_text(image+'\n')
        symbols=subprocess.check_output(['nm','-n',elf],text=True).splitlines()
        markers=[int(s.split()[0],16) for s in symbols if s.endswith(' LOG_FRAME_ACTIVE')]
        assert len(markers)==1;(out/'marker').write_text(str(markers[0])+'\n')
        binding={'runtime':'universal wasmi 0.46.0, deterministic registered WASI'}
    else:
        old=RUNTIME.parent/'streaming-source-2026-11-19'/('ct-fork' if case=='sabre' else 'go-fork')
        for name in ('snapshot.json','ct-memory.ld','libctmapper.a'):
            dst=out/name
            if not dst.exists():dst.symlink_to((old/name).resolve())
        gcc=RUNTIME/'cross/riscv32im-linux-x86_64/bin/riscv32-unknown-elf-gcc'
        build(out,target,rustc,gcc,HOST,'frequency_fused',fork=True)
        if not (out/'program.bin').exists():(out/'program.bin').symlink_to('checkpoint-fork.compact.bin')
        image=(out/'source.id').read_text().strip()
        binding={'runtime':'original fixed WASM2C archive and ready initialization',
                 'mapper_archive_sha256':sha256((out/'libctmapper.a').read_bytes()).hexdigest(),
                 'original_source_image':(old/'source.id').read_text().strip(),
                 'snapshot':json.loads((out/'snapshot.json').read_bytes())}
    report=dict(revision=rev,case=case,image=image,marker=int((out/'marker').read_text()),
                program_sha256=sha256((out/'program.bin').read_bytes()).hexdigest(),**binding)
    (out/'build.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('sabre','go','wasmi'))
    p.add_argument('--revision',default='HEAD')
    p.add_argument('--scratch',type=Path,default=SCRATCH)
    args=p.parse_args();repo=Path(__file__).resolve().parents[2]
    rev=subprocess.check_output(['git','rev-parse',args.revision+'^{commit}'],cwd=repo,text=True).strip()
    checkout=args.scratch/rev/'checkout';checkout.mkdir(exist_ok=True,parents=True)
    data=subprocess.check_output(['git','archive',rev,VM],cwd=repo)
    with tarfile.open(fileobj=BytesIO(data)) as tar:tar.extractall(checkout,filter='data')
    build_in(checkout/VM,args.case,AREA/'approved'/args.case,args.scratch/'target',rev)
