"""Attach the new workload harness to the pinned physical split replayer in an isolated host checkout."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

from build_fused_frequency import AREA,SCRATCH,VM


def compile_host(checkout,out):
    vm=checkout/VM
    host=vm/'resume'
    src=host/'src'
    f=src/'fork.rs'
    original=f.read_text()
    f.write_text(original+'\n#[path="../../diagnostics/fused_frequency_spans.rs"]\npub mod frequency_spans;\n')
    hybrid=src/'source_hybrid.rs'
    hybrid.write_text(hybrid.read_text()+'''
pub(super) fn frequency_delta(current:&mut MemoryImage, genesis:MemoryImage, folder:&Path)->Result<serde_json::Value>{
    delta_for(current,genesis,folder)
}
pub(super) fn frequency_image(genesis:MemoryImage, folder:&Path)->Result<MemoryImage>{
    completed(genesis,loaded(&folder.join("memory.delta"))?)
}
''')
    main=(src/'main.rs').read_text()
    gate='    match args.as_slice() {'
    if main.count(gate)!=1:raise ValueError('unknown original SDK dispatcher')
    dispatch='''
        [mode,program,marker,tape,expected,folder] if mode=="frequency-seal" || mode=="frequency-plan" =>
            fork::frequency_spans::seal(program.as_ref(),marker.parse()?,tape.as_ref(),expected.as_ref(),folder.as_ref(),mode=="frequency-seal"),
        [mode,program,folder,tape,expected] if mode=="frequency-restore" =>
            fork::frequency_spans::restore(program.as_ref(),folder.as_ref(),tape.as_ref(),expected.as_ref()),
        [mode,program,folder] if mode=="frequency-delta" =>
            fork::frequency_spans::delta(program.as_ref(),folder.as_ref()),
'''
    (src/'fused_main.rs').write_text(main.replace(gate,gate+dispatch))
    crate=host/'Cargo.toml'
    crate.write_text(crate.read_text()+'\n[[bin]]\nname="fused-frequency-spans"\npath="src/fused_main.rs"\n')
    target=AREA.parent/'large-original-source-2026-11-22/target'
    env=dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(target))
    subprocess.run(['cargo','build','--locked','--offline','--release','--manifest-path',crate,'--bin','fused-frequency-spans'],env=env,check=True)
    out.mkdir(parents=True,exist_ok=True)
    binary=out/'fused-frequency-spans'
    shutil.copy2(target/'release/fused-frequency-spans',binary)
    print(json.dumps({'original_replay_sha256':sha256(original.encode()).hexdigest(),
                      'program_sha256':sha256(binary.read_bytes()).hexdigest()}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--revision',default='HEAD')
    p.add_argument('--out',type=Path,default=AREA/'approved/host');a=p.parse_args()
    repo=Path(__file__).resolve().parents[2]
    rev=subprocess.check_output(['git','rev-parse',a.revision+'^{commit}'],cwd=repo,text=True).strip()
    dest=SCRATCH/rev/'span-checkout';dest.mkdir(parents=True,exist_ok=True)
    data=subprocess.check_output(['git','archive',rev,VM],cwd=repo)
    with tarfile.open(fileobj=BytesIO(data)) as tar:tar.extractall(dest,filter='data')
    compile_host(dest,a.out.resolve())
