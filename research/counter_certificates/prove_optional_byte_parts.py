"""Prove one previously screened byte-input budget using disjoint, reusable, stock recursive ranges."""

import argparse
from concurrent.futures import FIRST_COMPLETED,ThreadPoolExecutor,wait
import fcntl
from hashlib import sha256
import heapq
import json
import os
from pathlib import Path
import subprocess
from time import perf_counter

from build_byte_row_projection import ROOT,ID,IMAGE,HOST,SDK


TARGET=Path('tmp/large-original-source-2026-11-22/target').resolve()
CRATE=Path(__file__).resolve().parent/'ct_semantic_vm/resume/Cargo.toml'
TOOL=TARGET/'release/standalone_stock_parts'


def execute(cmd,env):
    p=subprocess.run(cmd,env=env,capture_output=True,text=True)
    if p.returncode:raise RuntimeError(f'{p.returncode} {p.stdout[-500:]} {p.stderr[-1400:]}')
    return p.stdout.strip()


def run(budget,workers,threads):
    base=ROOT/'go49152/budget';job=base/(str(budget)+'.job');d=base/(str(budget)+'-parts');d.mkdir(exist_ok=True,parents=True)
    expected=job.with_suffix('.journal').read_bytes();screen=json.loads((base/'screen.json').read_bytes())[str(budget)]
    if expected!=job.with_suffix('.executed').read_bytes():raise ValueError('unverified original budget execution')
    n=int(screen['measured_execution'].split('segments=')[-1]);start=perf_counter()
    env=dict(os.environ,RAYON_NUM_THREADS=str(threads),RISC0_SERVER_PATH=str(SDK/'sdk/r0vm'),CARGO_TARGET_DIR=str(TARGET),CARGO_BUILD_JOBS='4')
    env.pop('RISC0_DEV_MODE',None)
    with (d/'driver.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        (d/'driver.pid').write_text(str(os.getpid())+'\n')
        execute(['cargo','build','--offline','--release','--manifest-path',CRATE,'--bin','standalone_stock_parts'],env)
        execute([TOOL,'capture',d,IMAGE,job,job.with_suffix('.journal'),str(n)],env)
        plan=json.loads((d/'plan.json').read_bytes());pinhash=sha256(job.read_bytes()).hexdigest()
        if plan['image']!=ID.read_text().strip() or plan['journal']!=expected.hex() or plan['private']!=pinhash:
            raise ValueError('different captured program, input digest or public source')
        ready=[];parents={};left={};finished=set();retries={};futures={}
        def tree(a,w):
            if w==1:heapq.heappush(ready,(0,a,w));return
            m=1<<((w-1).bit_length()-1);left[a,w]=2
            for part in ((a,m),(a+m,w-m)):
                parents[part]=(a,w);tree(*part)
        tree(0,n)
        def prove(part):
            a,w=part;return json.loads(execute([TOOL,'work',d,str(a),str(w)],env))
        def state():
            report=dict(pid=os.getpid(),workers=workers,threads_per_worker=threads,segments=n,
                        verified_leaves=sum(w==1 for _,w in finished),verified_joins=sum(w>1 for _,w in finished),
                        active=len(futures),ready=len(ready),elapsed=perf_counter()-start,input_sha256=pinhash)
            tmp=d/'progress.writing';tmp.write_text(json.dumps(report)+'\n');tmp.replace(d/'progress.json')
        with (d/'events.jsonl').open('a',buffering=1) as log, ThreadPoolExecutor(max_workers=workers) as pool:
            while ready or futures:
                while len(futures)<workers and ready:
                    _,a,w=heapq.heappop(ready);future=pool.submit(prove,(a,w));futures[future]=(a,w)
                state();changed,_=wait(futures,timeout=30,return_when=FIRST_COMPLETED)
                for future in changed:
                    part=futures.pop(future)
                    try:report=future.result()
                    except Exception as error:
                        retries[part]=retries.get(part,0)+1;log.write(json.dumps(dict(range=part,attempt=retries[part],failure=str(error)))+'\n')
                        if retries[part]>2:raise
                        heapq.heappush(ready,(-part[1],*part));continue
                    log.write(json.dumps(report)+'\n');finished.add(part)
                    if part in parents:
                        parent=parents[part];left[parent]-=1
                        if not left[parent]:heapq.heappush(ready,(-parent[1],*parent))
        state();assert len(finished)==2*n-1 and (0,n) in finished
        final=json.loads(execute([TOOL,'finish',d,IMAGE,job.with_suffix('.journal'),job.with_suffix('.receipt')],env))
        execute([HOST,'verify',ID.read_text().strip(),job.with_suffix('.receipt'),job.with_suffix('.verified')],env)
        if job.with_suffix('.verified').read_bytes()!=expected:raise ValueError('fresh stock verifier disagrees with independently derived journal')
        final.update(seconds=perf_counter()-start,workers=workers,threads_per_worker=threads,final_receipt_sha256=sha256(job.with_suffix('.receipt').read_bytes()).hexdigest(),
                     private_sha256=pinhash,unresolved_assumptions=0)
        (d/'completed.json').write_text(json.dumps(final,indent=2)+'\n');print(json.dumps(final),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('budget',type=int)
    parser.add_argument('--workers',type=int,default=8);parser.add_argument('--threads',type=int,default=5)
    p=parser.parse_args();run(p.budget,p.workers,p.threads)
