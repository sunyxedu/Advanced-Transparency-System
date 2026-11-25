"""Build only the ordered catalogue guest from an isolated, committed source snapshot."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile


GUEST='ordered_catalog_source'
VM='research/counter_certificates/ct_semantic_vm'


def build(out, scratch, revision):
    repo=Path(__file__).resolve().parents[2]
    rev=subprocess.check_output(['git','rev-parse',revision+'^{commit}'],cwd=repo,text=True).strip()
    source=scratch/rev/'checkout'
    source.mkdir(parents=True,exist_ok=True)
    bundle=subprocess.check_output(['git','archive',rev,VM],cwd=repo)
    with tarfile.open(fileobj=BytesIO(bundle)) as archive:
        archive.extractall(source,filter='data')
    vm=source/VM
    tools=repo/'tmp/ct-semantic-vm-2026-11-18'
    toolchain=tools/'rust/bin/rustc'
    host=tools/'target/release/ct-semantic-host'
    sys.path.insert(0,str(vm))
    from build_recursion import compile_layer
    out.mkdir(parents=True,exist_ok=True)
    os.environ['CARGO_NET_OFFLINE']='true'
    image=compile_layer('step',None,None,(toolchain,host),scratch/rev/'target',out,'00'*32,binary=GUEST)
    (out/(GUEST+'.id')).write_text(image+'\n')
    inputs=('Cargo.toml','Cargo.lock','step/Cargo.toml','step/src/bin/'+GUEST+'/main.rs',
            'step/src/bin/monotone_graph/wire.rs','checkpoint_hash.rs')
    report=dict(revision=rev,image=image,program_sha256=sha256((out/(GUEST+'.bin')).read_bytes()).hexdigest(),
                sources={f:sha256((vm/f).read_bytes()).hexdigest() for f in inputs},rustc=str(toolchain))
    (out/'build.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision',default='HEAD')
    parser.add_argument('--out',type=Path,default=Path('tmp/ordered-catalog-source-2026-11-25/approved'))
    parser.add_argument('--scratch',type=Path,default=Path('/dev/shm/ats-ordered-catalog-guest'))
    args=parser.parse_args()
    build(args.out.resolve(),args.scratch.resolve(),args.revision)
