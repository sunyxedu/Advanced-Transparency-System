"""Process available genuine lifted source segments, preserving the original reusable SystemSplit boundary."""

import argparse
from concurrent.futures import ThreadPoolExecutor,wait,FIRST_COMPLETED
import json
import os
from pathlib import Path
import subprocess
from time import monotonic,sleep


def intervals(old,n,keep):
    """Dyadic nodes whose two inputs can be joined before the final checkpoint or its final halted suffix."""
    joins=[]
    tops=[]
    def visit(a,w):
        if w>1:
            visit(a,w//2)
            visit(a+w//2,w//2)
            joins.append((a,w))
    i=0
    while i<n:
        end=keep if i<keep else n
        width=1<<((end-i).bit_length()-1)
        pos=old+i
        if pos:
            width=min(width,pos&-pos)
        tops.append((i,width))
        visit(i,width)
        i+=width
    return tops,joins


def node(folder,a,w):
    return folder/(f"{a:05d}.lifted" if w==1 else f"range-{a}-{w}.lifted")


def drive(case,n,folder,jobs,threads,*,support=False):
    case_dir=folder/case
    dest=case_dir/str(n)
    manifest=json.loads((dest/"capture.json").read_text())
    old,size,keep=manifest["certified_prior_segments"],manifest["segments"],manifest["retained"]
    tops,needed=intervals(old,size,keep)
    tool=folder/"target/release/source_proof_parts"
    env=dict(os.environ,RAYON_NUM_THREADS=str(threads),OMP_NUM_THREADS=str(threads))
    def combine(a,w):
        label=(f"extra-{os.getpid()}-" if support else "")+f"range-{a}-{w}"
        with (dest/(label+".json")).open("w") as out,(dest/(label+".log")).open("w") as err:
            subprocess.run([tool,"join-range",dest,str(a),str(w)],env=env,check=True,stdout=out,stderr=err)
    pending=set(needed)
    running={}
    began=monotonic()
    previous=None
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        while pending or running or any(not node(dest,j,1).is_file() for j in range(size)):
            for a,w in sorted(tuple(pending),key=lambda p:(p[1],p[0])):
                if node(dest,a,w).is_file():
                    pending.remove((a,w))
                elif (len(running)<jobs and (not support or not (dest/f"range-{a}-{w}.lock").exists())
                      and node(dest,a,w//2).is_file() and node(dest,a+w//2,w//2).is_file()):
                    running[pool.submit(combine,a,w)]=(a,w)
                    pending.remove((a,w))
            count=sum(node(dest,j,1).is_file() for j in range(size))
            status=(count,len(needed)-len(pending)-len(running))
            if status!=previous:
                print(json.dumps(dict(elapsed=round(monotonic()-began,3),checked_lifts=count,
                                      complete_ranges=status[1],total_segments=size,internal_ranges=len(needed))),flush=True)
                previous=status
            if running:
                done,_=wait(running,timeout=2,return_when=FIRST_COMPLETED)
                for future in done:
                    running.pop(future)
                    future.result()
            elif pending or count<size:
                sleep(2)
    if support:
        return
    image=Path("tmp/streaming-source-2026-11-19")/(("ct" if case=="sabre" else "go")+"-fork")
    target=dest/"published"
    if not target.exists():
        seed=case_dir/("seed" if manifest["old"]==128 else "seed-"+str(manifest["old"]))
        with (dest/"final.json").open("w") as out,(dest/"final.log").open("w") as err:
            subprocess.run([tool,"finish",image/"checkpoint-fork.compact.bin",(image/"marker").read_text().strip(),
                            "19",seed,dest,target],check=True,stdout=out,stderr=err,
                           env=dict(env,RAYON_NUM_THREADS=str(max(threads,12)),OMP_NUM_THREADS=str(max(threads,12))))
    final=json.loads((dest/"final.json").read_text())
    assert final["total_new_joins"]==size+manifest["old_forest_roots"]-1
    assert final["prejoined_hash_proofs"]==len(needed)
    from check_source_extension import verified
    answer=verified(case,n,"seal",folder,Path("tmp"))
    (dest/"detached.json").write_text(json.dumps(answer,sort_keys=True)+"\n")
    print(json.dumps(dict(receipt=answer,saved_checkpoint=final,top_ranges=tops),sort_keys=True),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("n",type=int)
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    p.add_argument("--workers",type=int,default=2)
    p.add_argument("--threads",type=int,default=4)
    p.add_argument("--support",action="store_true")
    a=p.parse_args()
    drive(a.case,a.n,a.folder,a.workers,a.threads,support=a.support)
