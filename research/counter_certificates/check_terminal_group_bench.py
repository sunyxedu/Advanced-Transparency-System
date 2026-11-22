"""Replay terminal-only native timings with per-key/source/group equality checked against independent Python roots."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess

from packed_digit_runs import require
from terminal_group_cost import export


CASES=('go49152','sabre128','uneven')
SEEDS=(37091,86531)


def check(oracle,timing):
    f=oracle['source']['groups'];d=oracle['source']['keys']
    require((f,d)==(timing['source_groups'],timing['keys']),'different source group stream')
    for key,spec in timing['cases'].items():
        role,layout,mode=spec['role'],spec['layout'],spec['mode']
        price=oracle['roles'][role][layout]['perkey']
        j=price['direct_joins'];h=price['head_count']
        singleton=f if mode!='ref' else 0; span=j if mode!='ref' else 0; head=h if mode=='head' else 0
        require(spec['native_hashes']==j+singleton+span+head and spec['sha_blocks']==3*j+2*singleton+4*span+2*head
                and spec['preimage_bytes']==120*j+64*singleton+208*span+108*head,'incorrect native SHA tariff')
        online=timing['streamed'][key]
        native=price['actual_online_calls'] if role=='all' else f-d
        require(online['posting_joins']==native,'native live publication schedule differs from original geometry')
        for actual in (spec,online):
            for k,reported in actual['result'].items():
                expected=oracle['oracle'][role][layout if k=='ref' else k]
                require(reported==expected,'native commitment differs from the complete independently replayed root vector')
        require(len(spec['samples_ns'])==len(online['samples_ns'])==timing['rounds'],'incomplete native timing sample')


def quartiles(values):
    v=sorted(values)
    return dict(median_ns=median(v),q1_ns=v[len(v)//4],q3_ns=v[3*len(v)//4])


def measured_price(oracle,role,method,mode,kind):
    cost=oracle['roles'][role][method]['perkey']; s=oracle['source'];f=s['groups'];p=cost['head_count']
    j=cost['direct_joins'] if kind=='cases' or role=='final' else cost['actual_online_calls']
    a=f if mode!='ref' else 0; b=j if mode!='ref' else 0; h=p if mode=='head' else 0
    return dict(join=j,sha_calls=j+a+b+h,sha_blocks=3*j+2*a+4*b+2*h,preimage_bytes=120*j+64*a+208*b+108*h)


def run(work,rounds,requested_cpu,prepare):
    work.mkdir(parents=True,exist_ok=True)
    if prepare:
        for case in CASES:export(case,work)
    src=Path(__file__).with_name('terminal_group_bench')
    go=shutil.which('go') or '/usr/local/go/bin/go'
    binary=(work/'bench').resolve()
    subprocess.run([go,'build','-trimpath','-o',binary,src/'main.go',src/'rolling.go'],check=True)
    cpus=sorted(os.sched_getaffinity(0)); cpu=(37 if 37 in cpus else cpus[0]) if requested_cpu is None else requested_cpu
    require(cpu in cpus,'requested benchmark core unavailable')
    system=Path('/proc/cpuinfo').read_text().splitlines()
    machine=next(x.split(':',1)[1].strip() for x in system if x.startswith('model name'))
    features=next(x.split(':',1)[1].split() for x in system if x.startswith('flags'))
    details=dict(rounds_per_seed=rounds,seeds=SEEDS,cpu=cpu,model=machine,sha_ni='sha_ni' in features,
                 binary_sha256=sha256(binary.read_bytes()).hexdigest(),source_hashes={f.name:sha256(f.read_bytes()).hexdigest() for f in (src/'main.go',src/'rolling.go')})
    (work/'system.json').write_text(json.dumps(details,indent=2)+'\n')
    results={case:[] for case in CASES}
    for rep,seed in enumerate(SEEDS):
        for case in (CASES if rep==0 else tuple(reversed(CASES))):
            folder=work/case
            oracle=json.loads((folder/'oracle.json').read_bytes())
            require(sha256((folder/'groups.bin').read_bytes()).hexdigest()==oracle['source_digest'],'wrong input groups')
            proc=subprocess.run([binary,'-fixture',folder.resolve(),'-rounds',str(rounds),'-seed',str(seed)],capture_output=True,
                                check=True,preexec_fn=lambda:os.sched_setaffinity(0,{cpu}))
            measured=json.loads(proc.stdout);check(oracle,measured)
            (folder/f'run-{seed}.json').write_text(json.dumps(measured,indent=2)+'\n');results[case].append(measured)
    complete={}
    for case,values in results.items():
        oracle=json.loads((work/case/'oracle.json').read_bytes()); summary={}
        for family in ('cases','streamed'):
            samples={}
            for key,spec in values[0]['cases'].items():
                seq=[v for run in values for v in run[family][key]['samples_ns']]
                samples[key]=dict(**quartiles(seq),seed_medians=[run[family][key]['ns_median'] for run in values],
                                  alloc_bytes=[run[family][key]['extra_allocator_bytes_in_one_measured_run'] for run in values],
                                  **measured_price(oracle,spec['role'],spec['layout'],spec['mode'],family))
            summary[family]=samples
        complete[case]=summary
    (work/'timing.json').write_text(json.dumps(complete,indent=2)+'\n')
    return complete


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('work',type=Path);cli.add_argument('--rounds',type=int,default=15)
    cli.add_argument('--cpu',type=int);cli.add_argument('--reuse-fixtures',action='store_true');a=cli.parse_args()
    result=run(a.work,a.rounds,a.cpu,not a.reuse_fixtures)
    for case,axes in result.items():print(case,{k:(round(v['median_ns']/1e6,3),v['sha_blocks']) for k,v in axes['streamed'].items()})
