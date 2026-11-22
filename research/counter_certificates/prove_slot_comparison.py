"""Reuse the unchanged approved payload-bearing OSlot guest on the same genuine terminal source assumptions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from check_flat_sorted_source import env
from ct_semantic_index import verified_journal
from measure_run_source_controls import ROOT,SLOT


def prove(case,n):
    d=ROOT/(case+str(n))/'control'
    ids=json.loads((d/'jobs.json').read_bytes())
    job=ids['jobs']['OSlot']
    image=(SLOT/'online_slot_checkpoint.id').read_text().strip()
    host=Path(ids['host'])
    proof=d/'OSlot.receipt'
    if not proof.is_file():
        temporary=d/'OSlot.receipt.partial'
        priors=[ids['original_proofs'][key] for _,key in job['receive']]
        with (d/'OSlot.prove.log').open('w') as log:
            subprocess.run([host,'prove',job['program'],d/'OSlot.input',temporary,'succinct',*priors],
                           env=env(Path('tmp'),8),stdout=log,stderr=log,check=True)
        assert verified_journal(host,image,temporary)==(d/'OSlot.expected').read_bytes()
        temporary.replace(proof)
    assert verified_journal(host,image,proof)==(d/'OSlot.expected').read_bytes()
    print(json.dumps(dict(image=image,length=proof.stat().st_size,sha256=sha256(proof.read_bytes()).hexdigest())))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('size',type=int)
    a=p.parse_args();prove(a.case,a.size)
