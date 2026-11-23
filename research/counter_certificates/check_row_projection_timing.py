"""Rotate ordinary row, SHA-gap and all-raw sparse-WASM cold receivers on the same selected prefix."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_raw_row_projection import ROOT,HOST,PAGE_ID,ID
from check_raw_row_pages import ENTRY
from check_shared_window_genesis import config
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARDS


def run(n,core,rounds):
    dest=ROOT/('sabre'+str(n));store,_,_,_,_,go=config('sabre');guard=GUARDS/'sabre/guard-sparse/check'
    data=json.loads((dest/'pages.prices.json').read_bytes())['cases'];tested={}
    for label,case in data.items():
        if n==464 and label not in ('ordinary-464-few','ordinary-464-all','grouped-464-few','grouped-464-all'):continue
        audit=dest/'paged'/label
        modes=['pages','matched-gap','literal']
        if 'shared-single' in case['arms']:modes.append('shared-single')
        require('matched-gap' in case['arms'],'missing actual comparable gap receipt')
        want=(audit/'expected').read_bytes();kept={k:[] for k in modes};sizes={k:(audit/(k+'-cold')).stat().st_size for k in modes}
        digests={k:sha256((audit/(k+'-cold')).read_bytes()).hexdigest() for k in modes}
        for i in range(rounds):
            for method in modes[i%len(modes):]+modes[:i%len(modes)]:
                with TemporaryDirectory() as wd:
                    folder=Path(wd);fixtures=[store/'trust',guard,guard.parent/'profile.json',go]
                    if method=='pages':fixtures.append(PAGE_ID)
                    if method=='matched-gap':fixtures.extend((GUARDS/'raw-sha.so',GUARDS/'raw-gap-pages.id'))
                    if method=='shared-single':fixtures.append(ID)
                    for path in fixtures:
                        link=folder/path;link.parent.mkdir(exist_ok=True,parents=True);link.symlink_to(path.resolve())
                    (folder/'stock-verifier').symlink_to(HOST.resolve())
                    f=folder/'input';f.mkdir()
                    for suffix in ('dates','req',method+'-cold'):(f/suffix).symlink_to((audit/suffix).resolve())
                    env=dict(os.environ,RAYON_NUM_THREADS='1',GOMAXPROCS='1',OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',PYTHONDONTWRITEBYTECODE='1')
                    env.pop('RISC0_DEV_MODE',None)
                    cmd=['taskset','-c',str(core),sys.executable,ENTRY,'child',str(n),'0','--area',f,'--case',label,'--arm',method,'--variant','cold']
                    worker=subprocess.run(cmd,env=env,cwd=folder,capture_output=True)
                    if worker.returncode:raise RuntimeError(worker.stderr.decode())
                    require(worker.stdout==want,'different protected answer in cold timing')
                    kept[method].append(json.loads(worker.stderr))
        require(all(sha256((audit/(k+'-cold')).read_bytes()).hexdigest()==v for k,v in digests.items()),'packet changed between trials')
        tested[label]={k:dict(wire=sizes[k],sha256=digests[k],wall_ms=median(v['verify_ns'] for v in a)*1e-6,
                   all_wall_ms=[v['verify_ns']*1e-6 for v in a],cpu_ms=median(v['verify_cpu'] for v in a)*1000,
                   mapper_bytes=a[0]['supplied_mapper_bytes']) for k,a in kept.items()}
        print(n,label,{k:(v['wire'],round(v['wall_ms'],1)) for k,v in tested[label].items()},flush=True)
    (dest/'normalized-timing.json').write_text(json.dumps(dict(core=core,rounds=rounds,cases=tested),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('n',type=int);p.add_argument('--core',type=int,default=76)
    p.add_argument('--rounds',type=int,default=3);args=p.parse_args();run(args.n,args.core,args.rounds)
