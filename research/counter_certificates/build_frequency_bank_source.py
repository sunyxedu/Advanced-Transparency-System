"""Build the registered frequency directory from an isolated source revision."""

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


GUEST = 'frequency_bank_source'
AREA = Path('tmp/frequency-bank-source-2026-11-25').resolve()
SCRATCH = Path('/dev/shm/ats-frequency-bank-source')


def build(revision, scratch, out, *, binary=GUEST, target_files=None):
    repo=Path(__file__).resolve().parents[2]
    rev=subprocess.check_output(['git','rev-parse',revision+'^{commit}'],cwd=repo,text=True).strip()
    checkout=scratch/rev/'checkout'
    checkout.mkdir(exist_ok=True,parents=True)
    archive=subprocess.check_output(['git','archive',rev,VM],cwd=repo)
    with tarfile.open(fileobj=BytesIO(archive)) as tar:
        tar.extractall(checkout,filter='data')
    vm=checkout/VM
    runtime=repo/'tmp/ct-semantic-vm-2026-11-18'
    tools=runtime/'rust/bin/rustc',runtime/'target/release/ct-semantic-host'
    sys.path.insert(0,str(vm))
    from build_recursion import compile_layer
    os.environ['CARGO_NET_OFFLINE']='true'
    out.mkdir(exist_ok=True,parents=True)
    image=compile_layer('step',None,None,tools,scratch/'target',out,'00'*32,binary=binary)
    (out/(binary+'.id')).write_text(image+'\n')
    if target_files is None:
        target_files=['step/src/bin/ordered_catalog_cut_source/catalog.rs',
                      *[f'step/src/bin/{GUEST}/{file}.rs' for file in ('main','banks','births')]]
    inputs=['Cargo.toml','Cargo.lock','step/Cargo.toml','step/src/bin/monotone_graph/wire.rs','checkpoint_hash.rs',
            *target_files]
    manifest=dict(revision=rev,image=image,program_sha256=sha256((out/(binary+'.bin')).read_bytes()).hexdigest(),
                  sources={v:sha256((vm/v).read_bytes()).hexdigest() for v in inputs})
    (out/'build.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(manifest),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision',default='HEAD')
    parser.add_argument('--scratch',type=Path,default=SCRATCH)
    parser.add_argument('--out',type=Path,default=AREA/'approved')
    args=parser.parse_args()
    build(args.revision,args.scratch.resolve(),args.out.resolve())
