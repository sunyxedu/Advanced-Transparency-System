"""Rotated single-core measurements of the pinned authors' stock Keccak manager and one-word staging."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from check_double_mmb import HERE,OUT,invoke,stats
from packed_digit_runs import require


def quantile(values, p, q):
    ordered=sorted(values)
    return ordered[(p*len(ordered)-1)//q]


def run(case, rounds):
    core=min(os.sched_getaffinity(0))
    oracle=sha256((HERE/(case+'-stock.roots')).read_bytes()).digest()
    reference,_=stats(HERE/(case+'-stock'))
    ids=[i for i,r in enumerate(reference) if r[0]==5]
    require(ids,'no five-compression stock events')
    data={m:[] for m in ('old','early')}
    with TemporaryDirectory(dir=HERE) as temporary:
        base=Path(temporary)
        qs=base/'query-none'
        qs.write_text('')
        for round_id in range(rounds):
            for label in (('old','early') if round_id%2==0 else ('early','old')):
                output=base/(label+str(round_id))
                invoke(case,OUT/(case+'-f-mmb.leaves'),output,qs,label,pinned=core)
                require(sha256(Path(str(output)+'.roots').read_bytes()).digest()==oracle,'timed stock root mismatch')
                rows,res=stats(output)
                observed=[r[3] for r in rows]
                heavy=[observed[i] for i in ids]
                data[label].append(dict(total_ns=sum(observed),p99_ns=quantile(observed,99,100),
                    p999_ns=quantile(observed,999,1000),max_ns=max(observed),
                    heavy_median_ns=median(heavy),heavy_p99_ns=quantile(heavy,99,100),actual_hashes=res['work']))
                for ext in ('.roots','.work','.paths','.log'):
                    Path(str(output)+ext).unlink()
    return dict(case=case,rounds=rounds,affinity_cpu=core,n=len(reference),five_hash_dates=len(ids),
                scope='elapsed per input in authors linked-peaks/algo plus staging; original leaf digest supply and wire outside timer; each root checked',
                samples=data,median={m:{k:median(r[k] for r in v) for k in v[0]} for m,v in data.items()})


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+')
    parser.add_argument('--rounds',type=int,default=3)
    opts=parser.parse_args()
    for name in opts.cases:
        result=run(name,opts.rounds)
        (HERE/(name+'-stock-timing.json')).write_text(json.dumps(result,indent=2)+'\n')
        print(name,result['median'],flush=True)
