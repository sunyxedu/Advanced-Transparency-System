"""Produce a single genuine transparent conjunction of the original native BI issuance and the real continuing machine."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

from check_flat_sorted_source import env
from check_source_extension import pinned
from ct_semantic_index import verified_journal
import language_handoff_service as system
from monotone_graph import field
from packed_digit_runs import require


def build():
    import subprocess,tarfile
    from io import BytesIO
    base=system.ROOT;rev=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    rel=Path('research/counter_certificates/ct_semantic_vm');scratch=base/('guest-'+rev[:12]);scratch.mkdir(exist_ok=True,parents=True)
    raw=subprocess.check_output(['git','archive',rev,rel])
    with tarfile.open(fileobj=BytesIO(raw)) as tar:tar.extractall(scratch,filter='data')
    sys.path.insert(0,str((scratch/rel).resolve()));from build_recursion import compile_layer
    tools=Path('tmp/ct-semantic-vm-2026-11-18').resolve();os.environ['CARGO_NET_OFFLINE']='true'
    name='language_source_authority';image=compile_layer('step',None,None,(tools/'rust/bin/rustc',tools/'target/release/ct-semantic-host'),
                      Path('tmp/batch-source-cut-2026-11-22/rv-target').resolve(),scratch.resolve(),'00'*32,binary=name)
    require(image=='9b6ca8ee064bdf48cea470afe933e842bca12bb7c015523ae1c0348d81ad4518','different reproducible historical root endorser')
    code=(scratch/(name+'.bin')).read_bytes();(base/(name+'.bin')).write_bytes(code);(base/(name+'.id')).write_text(image+'\n')
    print(json.dumps(dict(revision=rev,image=image,binary_sha256=sha256(code).hexdigest())),flush=True)


def prove(case,c):
    seed=system.ROOT/(case+str(c)+'-seed');home=system.ROOT
    trust,program,host,notes=pinned(case,Path('tmp'));old=system.OLD/case/str(c)/'indexes/ordinary.receipt'
    image=(home/'language_source_authority.id').read_text().strip();biid=Path('tmp/horizon-projection-2026-11-21/final-binary_issuances.id').read_text().strip()
    oldjournal=verified_journal(host,biid,old)
    checked=json.loads((home/(case+str(c))/'state.json').read_bytes());ram=bytes.fromhex(checked['native_split_merkle'])
    subprocess.run([system.NATIVE,'wrap-split',trust.raw_image.hex(),seed/'single-prefix.bin',seed/'split.envelope'],check=True,capture_output=True)
    data=b'LSsrcin1'+trust.raw_image+ram+bytes.fromhex(biid)+field(oldjournal)
    want=b'LSauth01'+trust.raw_image+ram+bytes.fromhex(biid)+sha256(oldjournal).digest()
    (seed/'endorsement.input').write_bytes(data);dest=seed/'endorsement.receipt'
    args=[host,'execute',home/'language_source_authority.bin',seed/'endorsement.input',seed/'endorsement.executed',seed/'split.envelope',old]
    settings=env(Path('tmp'),8)
    with (seed/'endorsement.execute.log').open('w') as log:subprocess.run(args,env=settings,stdout=log,stderr=log,check=True)
    require((seed/'endorsement.executed').read_bytes()==want,'other program or native origin')
    if not dest.exists():
        with (seed/'endorsement.prove.log').open('w') as log:subprocess.run([host,'prove',home/'language_source_authority.bin',seed/'endorsement.input',
                           seed/'endorsement.pending','succinct',seed/'split.envelope',old],env=settings,stdout=log,stderr=log,check=True)
        require(verified_journal(host,image,seed/'endorsement.pending')==want,'wrong fused source authority')
        (seed/'endorsement.pending').replace(dest)
    require(verified_journal(host,image,dest)==want,'unverified fused source')
    print(case,dict(bytes=dest.stat().st_size,sha256=sha256(dest.read_bytes()).hexdigest(),journal=want.hex(),
                    cycles=(seed/'endorsement.execute.log').read_text().strip()),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('mode',choices=['build','prove'])
    cli.add_argument('case',nargs='?');cli.add_argument('cut',nargs='?',type=int);v=cli.parse_args()
    if v.mode=='build':build()
    else:prove(v.case,v.cut)
