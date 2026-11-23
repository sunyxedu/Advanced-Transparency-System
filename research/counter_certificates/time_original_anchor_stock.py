"""Reverify each saved original-source packet in a fresh process with only its local public profile and wire."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from check_original_anchor_stock_batch import OUT
from check_shared_window_genesis import config


def install(directory,case):
    origin,_,_,wasm,runner,notes=config(case)
    abi=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    for target in (origin/'trust',wasm,runner,notes,abi):
        link=directory/target;link.parent.mkdir(parents=True,exist_ok=True)
        link.symlink_to(target.resolve())


def run(case,n,repeat):
    source=OUT/(case+str(n));script=Path(__file__).with_name('check_original_anchor_stock_batch.py').resolve()
    runs=[];jobs=[]
    for cohort in ('audit','sparse'):
        folder=source/cohort;results=json.loads((folder/'result.json').read_text())
        for name,expected in results.items():
            for i in range(repeat):jobs.append((cohort,name,i,expected))
    Random(390615).shuffle(jobs)
    cpus=sorted(os.sched_getaffinity(0))
    pin=cpus[1] if case=='sabre' and len(cpus)>1 else cpus[0]
    os.sched_setaffinity(0,{pin})
    for cohort,name,i,expected in jobs:
        folder=source/cohort
        with TemporaryDirectory() as space:
            path=Path(space);install(path,case)
            request=path/'request';packet=path/'packet'
            request.write_bytes((folder/'requests').read_bytes());packet.write_bytes((folder/(name+'.cold')).read_bytes())
            assert sha256(packet.read_bytes()).hexdigest()==expected['wire_sha256']
            start=perf_counter()
            output=subprocess.check_output([sys.executable,script,case,str(n),'--read',packet,'--requests',request],
                                           cwd=path,text=True)
            wall=perf_counter()-start
            assert output.strip()==expected['answer']
            runs.append(dict(cohort=cohort,mode=name,trial=i,wall=wall))
    (source/'fresh-timing.json').write_text(json.dumps(dict(core=pin,runs=runs),indent=2)+'\n')
    print(case,len(runs),'isolated and checked cold processes')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('case');parser.add_argument('n',type=int)
    parser.add_argument('--repeat',type=int,default=3);args=parser.parse_args()
    run(args.case,args.n,args.repeat)
