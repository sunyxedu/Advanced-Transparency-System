"""Execute and seal the coordinate-run guest against real prior native issuer receipts."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
import subprocess

from check_shared_window_service import open128
from check_flat_sorted_source import env as native_environment
from ct_semantic_index import verified_journal
from original_extension_indexes import build_case
from check_native_crossover import put
import run_position_source as source


ROOT=Path('tmp/run-source-control-2026-11-22')
APPROVED=ROOT/'approved'


def inputs(case,n):
    s=open128(case) if n==128 else build_case(case,n)
    m=source.Material(s)
    ids=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in ('ordinary','grouped')]
    output=ROOT/(case+str(n))
    output.mkdir(parents=True,exist_ok=True)
    tape,expected=m.job(ids)
    put(output/'input',tape)
    put(output/'expected',expected)
    return s,m,output


def run(case,n,prove):
    s,m,out=inputs(case,n)
    image=(APPROVED/'run_position_source.id').read_text().strip()
    env=native_environment(Path('tmp'),8)
    pieces=[s.receipts[k] for k in ('ordinary','grouped')]
    cmd=[s.host,'execute',APPROVED/'run_position_source.bin',out/'input',out/'executed',*pieces]
    with (out/'execute.log').open('w') as log: subprocess.run(cmd,env=env,stdout=log,stderr=log,check=True)
    expected=(out/'expected').read_bytes()
    assert (out/'executed').read_bytes()==expected
    result=dict(source='RCclaim1',expected=sha256(expected).hexdigest(),image=image,records=n,epochs=len(m.frames),
                private_bytes=(out/'input').stat().st_size,coordinate_opening_bytes=m.witness_bytes,
                used_handle_pairs=len(pieces),prior_receipt_bytes=sum(p.stat().st_size for p in pieces),
                execution=(out/'execute.log').read_text().strip(),signed_size=s.sources['ordinary'][2])
    (out/'checked-execution.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result),flush=True)
    if prove:
        valid=False
        if (out/'receipt').is_file():
            try:valid=verified_journal(s.host,image,out/'receipt')==expected
            except ValueError:pass
        if not valid:
            with NamedTemporaryFile(dir=out) as target:
                with (out/'prove.log').open('w') as log:
                    subprocess.run([s.host,'prove',APPROVED/'run_position_source.bin',out/'input',target.name,'succinct',*pieces],
                                   env=env,stdout=log,stderr=log,check=True)
                assert verified_journal(s.host,image,Path(target.name))==expected
                put(out/'receipt',Path(target.name).read_bytes())
        assert verified_journal(s.host,image,out/'receipt')==expected
        result.update(receipt_bytes=(out/'receipt').stat().st_size,receipt_sha256=sha256((out/'receipt').read_bytes()).hexdigest())
        for k in ('ordinary','grouped'):
            prior=verified_journal(s.host,s.images[k],s.receipts[k])
            approved=source.bind(s.trust,k,s.images[k],prior,expected,s.signature,s.notes,[])
            assert approved.native[2:]==s.sources[k][2:]
        (out/'verified.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['go','sabre'])
    p.add_argument('size',type=int)
    p.add_argument('--prove',action='store_true')
    a=p.parse_args()
    run(a.case,a.size,a.prove)
