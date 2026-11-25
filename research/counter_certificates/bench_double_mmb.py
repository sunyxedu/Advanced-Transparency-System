"""Pinned single-core measurements of the authors' Keccak manager, preserving each verified trial."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median

from check_double_mmb import HERE,OUT,invoke,stats
from packed_digit_runs import require


def quantile(values, p, q):
    ordered=sorted(values)
    return ordered[(p*len(ordered)-1)//q]


def run(case, rounds, workers):
    require(rounds>=1 and workers>=1,'need a positive trial count')
    cores=sorted(os.sched_getaffinity(0))[:min(rounds,workers)]
    oracle=sha256((HERE/(case+'-stock.roots')).read_bytes()).digest()
    reference,_=stats(HERE/(case+'-stock'))
    ids=[i for i,r in enumerate(reference) if r[0]==5]
    require(ids,'no five-compression stock events')
    driver=Path(__file__).with_name('double_mmb_stock.clj').read_bytes()
    fingerprint=sha256(driver).hexdigest()
    root=HERE/('timing-'+case+'-'+fingerprint[:12])
    root.mkdir(parents=True,exist_ok=True)
    script=root/'stock.clj'
    if script.exists():
        require(script.read_bytes()==driver,'different frozen driver')
    else:
        script.write_bytes(driver)
    qs=root/'query-none'
    qs.write_text('')
    def measure(round_id):
        cpu=cores[round_id%len(cores)]
        found={}
        for label in (('old','early') if round_id%2==0 else ('early','old')):
            out=root/(label+'-'+str(round_id)+'-core'+str(cpu))
            path=Path(str(out)+'.json')
            if path.exists():
                saved=json.loads(path.read_text())
                require(saved['all_roots']==oracle.hex() and saved['driver']==fingerprint,'stale timed round')
                found[label]=saved['sample']
                continue
            invoke(case,OUT/(case+'-f-mmb.leaves'),out,qs,label,pinned=cpu,script=script)
            require(sha256(Path(str(out)+'.roots').read_bytes()).digest()==oracle,'timed stock root mismatch')
            rows,res=stats(out)
            observed=[r[3] for r in rows]
            heavy=[observed[i] for i in ids]
            found[label]=dict(total_ns=sum(observed),p99_ns=quantile(observed,99,100),
                    p999_ns=quantile(observed,999,1000),max_ns=max(observed),
                    heavy_median_ns=median(heavy),heavy_p99_ns=quantile(heavy,99,100),actual_hashes=res['work'])
            pending=path.with_suffix('.pending')
            pending.write_text(json.dumps(dict(driver=fingerprint,cpu=cpu,all_roots=oracle.hex(),sample=found[label])))
            pending.replace(path)
            for ext in ('.roots','.work','.paths'):
                Path(str(out)+ext).unlink()
        return found
    with ThreadPoolExecutor(max_workers=len(cores)) as pool:
        per_round=list(pool.map(measure,range(rounds)))
    data={label:[x[label] for x in per_round] for label in ('old','early')}
    return dict(case=case,rounds=rounds,paired_pinned_cpus=cores,n=len(reference),five_hash_dates=len(ids),
                paired_concurrency=len(cores),driver_sha256=fingerprint,
                scope='elapsed per input in authors linked-peaks/algo plus staging; original leaf supply and wire outside timer; each root verified',
                samples=data,median={m:{k:median(r[k] for r in v) for k in v[0]} for m,v in data.items()})


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+')
    parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--pair-cores',type=int,default=1,
                        help='run independent pairs in parallel, keeping both members of every pair on one CPU')
    opts=parser.parse_args()
    for name in opts.cases:
        result=run(name,opts.rounds,opts.pair_cores)
        (HERE/(name+'-stock-timing.json')).write_text(json.dumps(result,indent=2)+'\n')
        print(name,result['median'],flush=True)
