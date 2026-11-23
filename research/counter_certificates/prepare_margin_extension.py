"""Recreate the authenticated 144-to-189 source boundary using the original stock VM and reusable proof forest."""

import argparse
from concurrent.futures import FIRST_COMPLETED,ThreadPoolExecutor,wait
import json
from pathlib import Path
import subprocess
from check_flat_sorted_source import env
from check_original_anchor_source import HOST
from ct_semantic_index import verified_journal
from margin_source import AREA,IMAGE,prepare as margin_job
from original_extension_indexes import build_case,run
from packed_digit_runs import require
from prepare_source_extension import prepare
import external_prefix_caps as caps

EXT=AREA/'extension'
ROOT=Path('tmp')
ORIGINAL=ROOT/'large-original-source-2026-11-22'
VM=ROOT/'streaming-source-2026-11-19/go-fork'


def cmd(args,file,threads):
    with file.open('w') as out:subprocess.run(args,env=env(ROOT,threads),check=True,stdout=out,stderr=out)


def setup(threads):
    dest=EXT/'go/189';(EXT/'go').mkdir(exist_ok=True,parents=True)
    for name,target in [(EXT/'go/144',ORIGINAL/'go/144'),(EXT/'target',ORIGINAL/'target'),
                        (EXT/'go/prepared.json',ORIGINAL/'go/prepared.json')]:
        if not name.exists():name.symlink_to(target.resolve(),target_is_directory=target.is_dir())
        require(name.resolve()==target.resolve(),'incompatible existing source location')
    prepare('go',[189],EXT,ROOT,previous=144)
    if not (dest/'capture-result.log').exists():
        cmd([EXT/'target/release/source_proof_parts','capture',VM/'checkpoint-fork.compact.bin',
             (VM/'marker').read_text().strip(),'19',EXT/'go/seed-144',dest/'input',dest/'manifest',dest],
            dest/'capture-result.log',threads)
    capture=json.loads((dest/'capture-result.log').read_text())
    require(capture['old']==144 and capture['new']==189 and bytes.fromhex(capture['journal'])==
            (dest/'expected').read_bytes(),'incorrect native capture')


def seal(workers,threads):
    dest=EXT/'go/189';plan=json.loads((dest/'capture-result.log').read_text())
    n=plan['segments'];first=plan['certified_prior_segments'];fence=plan['retained']
    tool=EXT/'target/release/source_proof_parts';published=dest/'published'/str(plan['epoch'])/'source.receipt'
    if not published.exists():
        tasks={(i,1):() for i in range(n)}
        for h in range(1,n.bit_length()):
            width=1<<h
            for i in range(n-width+1):
                if (first+i)%width==0 and not i<fence<i+width:
                    tasks[i,width]=((i,width//2),(i+width//2,width//2))
        def work(i,w):
            params=[tool,'worker',dest,str(i)] if w==1 else [tool,'join-range',dest,str(i),str(w)]
            cmd(params,dest/f'proof-{i}-{w}.jsonl',threads)
        finished=set();active={}
        with ThreadPoolExecutor(max_workers=workers) as executor:
            while tasks or active:
                for item,deps in sorted(list(tasks.items()),key=lambda kv:(-kv[0][1],kv[0][0])):
                    if len(active)==workers:break
                    if all(k in finished for k in deps):
                        active[executor.submit(work,*item)]=item;del tasks[item]
                require(bool(active),'impossible native forest schedule')
                done,_=wait(active,return_when=FIRST_COMPLETED)
                for f in done:f.result();finished.add(active.pop(f))
        cmd([tool,'finish',VM/'checkpoint-fork.compact.bin',(VM/'marker').read_text().strip(),'19',EXT/'go/seed-144',
             dest,dest/'published'],dest/'finish.log',threads)
    require(verified_journal(HOST,plan['source_image'],published)==(dest/'expected').read_bytes(),
            'failed original CARRY source assumption')


def finish(threads):
    dest=EXT/'go/189'
    for k in ('ordinary','grouped'):
        if not (dest/'indexes'/(k+'.receipt')).exists():run('go',189,k,EXT,ROOT,True)
    s=build_case('go',189,folder=EXT)
    parent=dest/'published/5/source.receipt';j=verified_journal(HOST,s.trust.raw_image.hex(),parent)
    tape,expected,rows,exp=margin_job(s,5,j)
    require(exp==1,'expected exactly one nontrivial authentic rank refinement')
    out=AREA/'go189';out.mkdir(parents=True,exist_ok=True)
    (out/'input').write_bytes(tape);(out/'expected').write_bytes(expected)
    (out/'sample').write_bytes(caps.encode([s.signature,rows]))
    if not (out/'receipt').exists():cmd([HOST,'prove',AREA/'guest.bin',out/'input',out/'receipt','succinct',parent],
                                       out/'prove.log',threads)
    require(verified_journal(HOST,IMAGE,out/'receipt')==expected,'different source margins at the new cut')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('step',choices=('setup','seal','finish'));p.add_argument('--jobs',type=int,default=6)
    p.add_argument('--threads',type=int,default=6);a=p.parse_args()
    require(a.jobs>0 and a.threads>0,'invalid source worker budget')
    if a.step=='setup':setup(a.threads)
    elif a.step=='seal':seal(a.jobs,a.threads)
    else:finish(a.threads)
