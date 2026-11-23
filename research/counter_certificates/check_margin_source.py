"""Build the pinned fanout guest and independently verify its normalized historical source tables."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tarfile
from io import BytesIO
from check_flat_sorted_source import env
from check_original_anchor_source import actual,HOST,SDK
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from margin_source import AREA,IMAGE,authorise,check_frame,prepare
from packed_digit_runs import require


def build(issued=False):
    from margin_issued import IMAGE as issued_image
    revision='4f4a6c5' if issued else '687691e'
    binary='margin_issued' if issued else 'margin_source'
    destination='issued.bin' if issued else 'guest.bin'
    relative='research/counter_certificates/ct_semantic_vm'
    stage=(AREA/'build').resolve();stage.mkdir(parents=True,exist_ok=True)
    data=subprocess.check_output(['git','archive',revision,relative])
    with tarfile.open(fileobj=BytesIO(data)) as archive:archive.extractall(stage,filter='data')
    target=(AREA/'rv-target').resolve();arch='riscv32im-risc0-zkvm-elf'
    flags='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    settings=dict(os.environ,RUSTC=str(SDK/'rust/bin/rustc'),CARGO_TARGET_DIR=str(target),
                  CARGO_NET_OFFLINE='true',CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS=flags)
    with (AREA/('issued-build.log' if issued else 'build.log')).open('w') as out:
        subprocess.run(['cargo','build','--locked','--offline','--release','--target',arch,'--manifest-path',
                        stage/relative/'step/Cargo.toml','--bin',binary],env=settings,stdout=out,stderr=out,check=True)
    image=subprocess.check_output([HOST,'pack',target/arch/'release'/binary,AREA/destination],text=True).strip()
    require(image==(issued_image if issued else IMAGE),'different source approval');print(image,flush=True)


def run(case,n,action,threads):
    s,e,parent,signed=actual(case,n);home=AREA/(case+str(n));home.mkdir(parents=True,exist_ok=True)
    previous=verified_journal(HOST,s.trust.raw_image.hex(),parent)
    tape,expect,rows,expansions=prepare(s,e,previous)
    (home/'input').write_bytes(tape);(home/'sample').write_bytes(caps.encode([signed,rows]))
    if action in ('execute','prove'):
        cmd=([HOST,'execute',AREA/'guest.bin',home/'input',home/'executed',parent] if action=='execute' else
             [HOST,'prove',AREA/'guest.bin',home/'input',home/'receipt','succinct',parent])
        with (home/(action+'.log')).open('w') as out:
            subprocess.run(cmd,env=env(Path('tmp'),threads),stdout=out,stderr=out,check=True)
        if action=='execute':require((home/'executed').read_bytes()==expect,'changed actual original margin catalogue')
        print(case,action,expansions,flush=True)
    else:
        approved=authorise(s.trust,HOST,home/'receipt',signed,s.notes)
        for epoch,(base,tab,fan,h,path) in enumerate(rows,1):check_frame(approved,epoch,base,tab,fan,h,path)
        for i,(base,tab,fan,h,path) in enumerate(rows):
            if tab:
                bad=list(fan);bad[0]=(bad[0]+1)%(len(tab)+1)
                try:check_frame(approved,i+1,base,tab,bad,h,path)
                except ValueError:break
                else:raise AssertionError('accepted a changed source fanout')
        summary=dict(epochs=e,raw=n,rows=sum(len(v[1]) for v in rows),native_group_expansions=expansions,
                     source_bytes=(home/'receipt').stat().st_size,source=IMAGE,scope=expect.hex())
        (home/'verified.json').write_text(json.dumps(summary,indent=2)+'\n');print(case,summary,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('build','build-issued','execute','prove','verify'))
    p.add_argument('case',nargs='?');p.add_argument('n',type=int,nargs='?');p.add_argument('--threads',type=int,default=8)
    a=p.parse_args()
    if a.action.startswith('build'):build(a.action=='build-issued')
    else:run(a.case,a.n,a.action,a.threads)
