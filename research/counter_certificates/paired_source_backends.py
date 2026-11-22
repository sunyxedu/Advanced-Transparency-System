"""Wrap the actual previously issued historical source programs with one approved final RISC Zero backend."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from check_shared_window_genesis import config
from packed_digit_runs import require


ROOT=Path('tmp/paired-source-wrappers-2026-11-22')
BACKENDS=Path('tmp/batch-source-cut-2026-11-22/receipt-backends')
CUTS=Path('tmp/batch-source-cut-2026-11-22')
SOURCES=Path('tmp/large-original-source-2026-11-22')
SUCCESSOR=Path('tmp/single-successor-2026-11-22')
AGE=Path('tmp/age-validity-2026-11-22')
CASES={'sabre':(464,6),'go':(144,4)}


def files(case,family):
    size,epochs=CASES[case];store,trust,_,_,_,_=config(case);out=ROOT/(case+str(size))
    if family=='carry':
        stark=SOURCES/case/str(size)/'published'/str(epochs)/'source.receipt'
        return trust.raw_image.hex(),stark,CUTS/case/'parent.groth16'
    if family=='ordinary':
        program=(store.parent/'final-binary_issuances.id').read_text().strip();stark=SOURCES/case/str(size)/'indexes/ordinary.receipt'
    elif family=='successor':
        program=(SUCCESSOR/'approved/successor_source.id').read_text().strip();stark=SUCCESSOR/(case+str(size))/'per-key/receipt'
    elif family=='compact31':
        program=(AGE/'compact-approved/core_validity.id').read_text().strip();stark=AGE/case/str(size)/'compact31/receipt'
    else:raise ValueError('unknown historical source')
    return program,stark,out/(family+'.groth16')


def verify(backend,image,receipt):
    require(backend in ('stark','groth16'),'choose an independently installed receipt backend')
    with TemporaryDirectory() as scratch:
        out=Path(scratch)/'journal'
        call=subprocess.run([BACKENDS,'verify',image,backend,receipt,out],capture_output=True)
        require(call.returncode==0,'different genuine source image, assumed receipt, backend, or altered proof')
        return out.read_bytes()


def stage(case,family,prove=False):
    image,stark,wrapped=files(case,family);out=ROOT/(case+str(CASES[case][0]));out.mkdir(parents=True,exist_ok=True)
    journal=verify('stark',image,stark)
    expected=(out/(family+'.journal'));expected.write_bytes(journal)
    if family=='carry':require(stark.read_bytes()==(CUTS/case/'parent').read_bytes(),'different existing CARRY parent')
    started=perf_counter()
    if not wrapped.exists():
        require(prove and family!='carry','real wrapped receipt is pending')
        pending=out/(family+'.pending');env=dict(os.environ);env.pop('RISC0_DEV_MODE',None)
        env['RISC0_SERVER_PATH']=str(Path('tmp/ct-semantic-vm-2026-11-18/sdk/r0vm').resolve())
        process=subprocess.run([BACKENDS,'wrap',image,stark,pending],env=env,capture_output=True)
        (out/(family+'.wrap.log')).write_bytes(process.stdout+process.stderr)
        require(process.returncode==0 and verify('groth16',image,pending)==journal,'native wrapper did not preserve the stock verified journal')
        pending.replace(wrapped)
    require(verify('groth16',image,wrapped)==journal,'different genuine protected statement')
    for mode,file in [('stark',wrapped),('groth16',stark)]:
        try:verify(mode,image,file)
        except ValueError:pass
        else:raise AssertionError('wrong backend accepted')
    meta=dict(program=image,original_stark_bytes=stark.stat().st_size,stark_sha256=sha256(stark.read_bytes()).hexdigest(),
              wrapped_bytes=wrapped.stat().st_size,groth16_sha256=sha256(wrapped.read_bytes()).hexdigest(),
              journal_bytes=len(journal),journal_sha256=sha256(journal).hexdigest(),both_typed_checks=True,
              independent_verification_including_optional_wrap_seconds=perf_counter()-started)
    (out/(family+'.checked.json')).write_text(json.dumps(meta,indent=2)+'\n')
    print(case,family,meta,flush=True)


if __name__=='__main__':
    command=argparse.ArgumentParser(description=__doc__);command.add_argument('case',choices=CASES)
    command.add_argument('families',nargs='+',choices=['carry','ordinary','successor','compact31'])
    command.add_argument('--wrap',action='store_true');args=command.parse_args()
    for name in args.families:stage(args.case,name,args.wrap)
