"""Build the two independently pinned transparent aggregation layers for the measured mapper."""

import argparse
import json
import os
from pathlib import Path
import subprocess

from build_guest import HERE


def compile_layer(name, child, variable, tools, target, out, policy, *, binary=None, features=()):
    rustc, host=tools
    machine='riscv32im-risc0-zkvm-elf'
    environment=dict(os.environ,RUSTC=str(rustc),CARGO_TARGET_DIR=str(target))
    if variable is not None:
        environment[variable]=child
    environment["VINDEX_POLICY_SHA256"]=policy
    environment['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']=(
        '-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"')
    package='ct-semantic-'+name
    executable=binary or package
    extra=['--features',','.join(features)] if features else []
    subprocess.run(['cargo','build','--locked','--release',*extra,'--target',machine,'--manifest-path',HERE/'Cargo.toml',
                    '-p',package,'--bin',executable],env=environment,check=True)
    elf=target/machine/'release'/executable
    return subprocess.check_output([host,'pack',elf,out/((binary or name)+'.bin')],text=True).strip()


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for field in ('rustc','host','target','output'):
        p.add_argument(field,type=Path)
    p.add_argument('--source-id')
    p.add_argument('--view-heap',choices=('reuse','bump'),default='reuse')
    modes=p.add_mutually_exclusive_group()
    modes.add_argument('--balance',action='store_true')
    modes.add_argument('--checkpoint',action='store_true')
    modes.add_argument('--checkpoint-reference',action='store_true')
    modes.add_argument('--fork-directory',action='store_true')
    modes.add_argument('--view',action='store_true')
    p.add_argument('--policy-sha',default='e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36')
    a=p.parse_args()
    if any(len(h)!=64 or bytes.fromhex(h).hex()!=h for h in ((a.policy_sha,) if a.view else (a.source_id or '',a.policy_sha))):
        raise ValueError('invalid trusted mapper image')
    a.output.mkdir(exist_ok=True,parents=True)
    shared=((a.rustc.resolve(),a.host.resolve()),a.target.resolve(),a.output.resolve(),a.policy_sha)
    extra={}
    if a.view:
        features=('stack-sha','recycling-heap') if a.view_heap=='reuse' else ('stack-sha',)
        ident=compile_layer('step',None,None,*shared,binary='checkpoint_view',features=features)
        elf=a.target/'riscv32im-risc0-zkvm-elf/release/checkpoint_view'
        syms=subprocess.check_output(['nm','-n',elf],text=True).splitlines()
        markers=[int(s.split()[0],16) for s in syms if s.endswith(' LOG_FRAME_ACTIVE')]
        if len(markers)!=1 or markers[0]%4:
            raise ValueError('missing aligned directory frame marker')
        (a.output/'view.id').write_text(ident+'\n')
        (a.output/'marker').write_text(str(markers[0])+'\n')
        print(json.dumps(dict(view=ident,marker=markers[0],heap=a.view_heap),sort_keys=True))
        raise SystemExit
    if a.fork_directory:
        wrapper=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared,binary='checkpoint_fork_root')
        reference=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared,binary='checkpoint_reference')
        print(json.dumps(dict(policy=a.policy_sha,source=a.source_id,wrapper=wrapper,reference=reference),sort_keys=True))
        raise SystemExit
    if a.checkpoint_reference:
        reference=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared,binary='checkpoint_reference')
        print(json.dumps(dict(policy=a.policy_sha,source=a.source_id,reference=reference),sort_keys=True))
        raise SystemExit
    if a.checkpoint:
        step=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared,binary='checkpoint_step')
        chain=compile_layer('chain',step,'CT_CHECKPOINT_STEP_IMAGE_ID',*shared,binary='checkpoint_chain')
        extra['interval']=compile_layer('chain',step,'CT_CHECKPOINT_STEP_IMAGE_ID',*shared,binary='checkpoint_interval')
        extra['bulk']=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared,binary='checkpoint_bulk')
        extra['work']=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared,binary='checkpoint_work')
    elif a.balance:
        step=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared,binary='balance_step')
        chain=compile_layer('chain',step,'CT_BALANCE_STEP_IMAGE_ID',*shared,binary='balance_chain')
    else:
        step=compile_layer('step',a.source_id,'CT_SOURCE_IMAGE_ID',*shared)
        chain=compile_layer('chain',step,'CT_STEP_IMAGE_ID',*shared)
    print(json.dumps(dict(policy=a.policy_sha,source=a.source_id,step=step,chain=chain,**extra),sort_keys=True))
