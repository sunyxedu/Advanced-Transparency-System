"""Fresh-process interleaved native publisher timing, emitting each staged release before seeing the next."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from subprocess import check_output
import sys
from time import perf_counter,process_time

from birth_carry_digit import BirthCarry,PreviousRootCarry
from check_four_slot_workloads import load
from four_slot_publisher import Canonical,Geometry
from hot_digit_portfolio import HotDigit
from named_prefix_patricia import Archive,Layout,LEXICAL
from packed_digit_runs import require
from time_hot_digit_reads import native_memory


AREA=Path('tmp/hot-slot-real-2026-11-23')
POLICIES=('plain','direct-flat','birth-carry','previous-root','two-root-flat','insured','insured-repeat')


def once(case,width,axis,mode):
    dates,frames,_,_=load(case,width);area=AREA/(case+str(width))/axis
    prior=json.loads((area/(mode+'.json')).read_text());layout=Layout(0 if axis=='hash' else LEXICAL)
    start=perf_counter();cpu=process_time();geometry=Archive(Geometry(layout))
    if mode=='plain':db=Canonical(geometry,'radix4')
    elif mode in ('previous-root','two-root-flat'):db=PreviousRootCarry(geometry,reuse=mode=='previous-root')
    elif mode in ('direct-flat','birth-carry'):db=BirthCarry(geometry,reuse=mode=='birth-carry')
    else:db=HotDigit(geometry,mode)
    for step in frames:
        geometry.append(step);db.store.roots.append(db.emit(geometry.roots[-1]))
    elapsed=perf_counter()-start;consumed=process_time()-cpu
    result=sha256(b''.join(db.store.root(i) for i in range(len(dates)+1))).hexdigest()
    require(result==prior['new_root_sequence'],'first-arrival streaming history diverged')
    return dict(wall=elapsed,cpu=consumed,**native_memory(),epochs=len(dates))


def run(case,width,axis,repeats):
    jobs=list(POLICIES);rng=Random(42613);samples={mode:[] for mode in jobs}
    for i in range(repeats):
        rng.shuffle(jobs)
        for mode in jobs:
            data=check_output([sys.executable,__file__,'--one',case,str(width),axis,mode])
            samples[mode].append(json.loads(data))
    out={mode:dict(fresh=ts,medians={k:median(v[k] for v in ts) for k in ts[0]}) for mode,ts in samples.items()}
    area=AREA/(case+str(width))/axis
    (area/'streaming-writer.json').write_text(json.dumps(out,indent=2)+'\n')
    for mode in POLICIES:print(case,axis,mode,out[mode]['medians'],flush=True)


if __name__=='__main__':
    if len(sys.argv)==6 and sys.argv[1]=='--one':print(json.dumps(once(sys.argv[2],int(sys.argv[3]),sys.argv[4],sys.argv[5])))
    else:
        p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('width',type=int)
        p.add_argument('axis',choices=('hash','lex'));p.add_argument('--repeats',type=int,default=5)
        a=p.parse_args();run(a.case,a.width,a.axis,a.repeats)
