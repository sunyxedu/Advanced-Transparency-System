"""Price the coordinate guest with strict, matching native terminal authority checks inside its source circuit."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from check_flat_sorted_source import env
from check_native_crossover import put
from ct_semantic_index import verified_journal
from measure_run_source_controls import ROOT,COST


def run(case,n,prove):
    area=ROOT/(case+str(n))/'control'
    catalog=json.loads((area/'jobs.json').read_bytes())
    job=catalog['jobs']['RC']
    dest=area/'strict'
    dest.mkdir(parents=True,exist_ok=True)
    binary=ROOT/'strict/run_position_source.bin'
    image=(ROOT/'strict/run_position_source.id').read_text().strip()
    data=(area/'RC.input').read_bytes()
    expected=(area/'RC.expected').read_bytes()
    assert data[:8]==b'RCinput1' and expected[:8]==b'RCclaim1'
    expected=b'RCclaim2'+expected[8:]
    put(dest/'expected',expected)
    put(dest/'input',b'RCinput2'+data[8:])
    presumptions=catalog['original_proofs']
    args=[presumptions[k] for _,k in job['receive']] if presumptions else []
    if presumptions:
        cmd=[catalog['host'],'execute',binary,dest/'input',dest/'journal',*args]
    else:
        cmd=[COST,binary,dest/'input',dest/'journal']
        for img,k in job['receive']:cmd.extend([img,area/(k+'.journal')])
    with (dest/'execute.log').open('w') as f:
        subprocess.run(cmd,check=True,env=env(Path('tmp'),8),stdout=f,stderr=f)
    assert (dest/'journal').read_bytes()==expected
    result=dict(image=image,raw_records=n,assumptions=len(job['receive']),genuine_original_issuers=bool(presumptions),
                source=expected[:8].decode(),bytes=len(data),**{k:int(v)for k,v in re.findall(r'(user_cycles|segments)=(\d+)',(dest/'execute.log').read_text())})
    put(dest/'prices.json',(json.dumps(result,indent=2)+'\n').encode())
    print(result,flush=True)
    if prove:
        assert presumptions
        if not (dest/'receipt').is_file():
            with (dest/'prove.log').open('w') as f:subprocess.run(
                [catalog['host'],'prove',binary,dest/'input',dest/'new.receipt','succinct',*args],
                env=env(Path('tmp'),8),check=True,stdout=f,stderr=f)
            assert verified_journal(Path(catalog['host']),image,dest/'new.receipt')==expected
            (dest/'new.receipt').replace(dest/'receipt')
        assert verified_journal(Path(catalog['host']),image,dest/'receipt')==expected
        result.update(proof_bytes=(dest/'receipt').stat().st_size,sha256=sha256((dest/'receipt').read_bytes()).hexdigest())
        put(dest/'verified.json',(json.dumps(result,indent=2)+'\n').encode())
        print(result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('--prove',action='store_true')
    args=p.parse_args();run(args.case,args.n,args.prove)
