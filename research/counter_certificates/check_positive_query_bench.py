"""Pack the actual positive query packets and time a separate compiled raw/metadata/decompression verifier."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess

import alphabetic_layout_menu as menu
from packed_digit_runs import require
import positive_group_opening as positive
import shared_window_codec as wire


CASES=('large','go','sabre','large-existing','go-existing','sabre-existing')
SEEDS=(72911,95401)


def prepare(path,folder):
    folder.mkdir(parents=True,exist_ok=True)
    f=json.loads(path.read_bytes())
    req={int(v['key'],16):v['positions'] for v in f['requested']}
    records={v['position']:b64decode(v['body'],validate=True) for v in f['records']}
    native=b64decode(f['posting'],validate=True)
    out={}
    for name,c in f['layouts'].items():
        key=bytes.fromhex(c['root']);directory=b64decode(c['directory'],validate=True)
        packet=[directory,native,[records[p] for p in sorted(records)]]
        data,options=wire.encode(packet)
        require(positive.read(f['directory_count'],key,req,wire.decode(data),weighted=c['weighted'])==records,
                'different Python source reference for selected openings')
        (folder/(name+'.wire')).write_bytes(data)
        info=dict(expected=c['expected_blocks'],response=len(data),options=options,mode=data[8],
                  directory_bytes=len(directory),posting_bytes=len(native))
        if 'catalogue' in c:
            meta=c['catalogue'];proof=[meta['index'],[bytes.fromhex(h) for h in meta['siblings']]]
            issued=bytes.fromhex(meta['root'])
            def certify(actual):menu.check(issued,meta['count'],proof,actual)
            require(positive.read(f['directory_count'],None,req,packet,weighted=True,verify_root=certify)==records,
                    'layout was not authenticated by the held native catalogue')
            encoded,opts=wire.encode([[proof,directory],*packet[1:]])
            (folder/(name+'-catalogue.wire')).write_bytes(encoded)
            info.update(catalogue_count=meta['count'],catalogue_index=meta['index'],catalogue_path=len(proof[1]),
                        catalogue_response=len(encoded),catalogue_mode=encoded[8],catalogue_options=opts)
        out[name]=info
    return dict(variants=out,raw_bytes=sum(map(len,records.values())),raw_sha_blocks=sum((len(b)+73)//64 for b in records.values()),
                fixture_sha256=sha256(path.read_bytes()).hexdigest(),positive_selections=f['selected'],unique_records=len(records),
                unique_keys=len(req),directory_count=f['directory_count'],population=f['population'])


def check(result,reference):
    require((result['selected'],result['distinct_positions'])==(reference['positive_selections'],reference['unique_records']),
            'different positive requests')
    for key,v in result['timing'].items():
        name,mode=key.split('/');case=reference['variants'][name]
        require(result['sizes'][name]['actual_response_bytes']==case['response'],'different transport proof')
        if mode not in ('transport','raw-hashes'):
            require(v['native_sha_blocks']==case['expected'],'incorrect native hash cost')
        if mode not in ('native-prehashed','transport'):
            require(v['raw_sha_blocks']==reference['raw_sha_blocks'],'incorrect deduplicated raw SHA cost')
        if mode.startswith('catalogue'):
            require(result['sizes'][name]['actual_catalogue_response_bytes']==case['catalogue_response'] and
                    v['catalogue_sha_blocks']==1+2*case['catalogue_path'],'incorrect genuine catalogue cost')


def run(fixtures,output,rounds,cpu):
    output.mkdir(parents=True,exist_ok=True)
    folder=Path(__file__).with_name('positive_query_bench')
    sources=tuple(sorted(folder.glob('*.go')))
    sources=tuple(f for f in sources if not f.name.endswith('_test.go'))
    go=shutil.which('go') or '/usr/local/go/bin/go'
    binary=(output/'reader').resolve()
    subprocess.run([go,'build','-trimpath','-o',binary,*sources],check=True,env=dict(os.environ,CGO_ENABLED='1'))
    allowed=sorted(os.sched_getaffinity(0));core=(37 if 37 in allowed else allowed[0]) if cpu is None else cpu
    require(core in allowed,'unavailable positive-proof CPU')
    machine=Path('/proc/cpuinfo').read_text().splitlines()
    system=dict(locked_cpu=core,model=next(x.split(':',1)[1].strip() for x in machine if x.startswith('model name')),
                sha_ni='sha_ni' in next(x.split(':',1)[1].split() for x in machine if x.startswith('flags')),
                seeds=SEEDS,rounds_per_seed=rounds,binary_sha256=sha256(binary.read_bytes()).hexdigest(),
                code={x.name:sha256(x.read_bytes()).hexdigest() for x in sources})
    (output/'system.json').write_text(json.dumps(system,indent=2)+'\n')
    prices={case:prepare(fixtures/(case+'.json'),output/case) for case in CASES}
    (output/'prices.json').write_text(json.dumps(prices,indent=2)+'\n')
    measurements={case:[] for case in CASES}
    for j,seed in enumerate(SEEDS):
        for case in (CASES if j==0 else tuple(reversed(CASES))):
            dest=output/case
            result=json.loads(subprocess.run([binary,'-fixture',(fixtures/(case+'.json')).resolve(),'-packets',dest.resolve(),
                            '-rounds',str(rounds),'-seed',str(seed)],capture_output=True,check=True,
                            preexec_fn=lambda:os.sched_setaffinity(0,{core})).stdout)
            check(result,prices[case]);measurements[case].append(result)
            (dest/f'run-{seed}.json').write_text(json.dumps(result,indent=2)+'\n')
    outcome={}
    for name,runs in measurements.items():
        modes={}
        for method,v in runs[0]['timing'].items():
            data=sorted(t for r in runs for t in r['timing'][method]['samples_ns'])
            modes[method]=dict(median_ns=median(data),q1_ns=data[len(data)//4],q3_ns=data[(3*len(data))//4],
                               seed_medians_ns=[r['timing'][method]['median_ns'] for r in runs],
                               native_sha=v['native_sha_blocks'],native_hashes=v['native_hashes'],raw_sha=v['raw_sha_blocks'],
                               catalogue_sha=v['catalogue_sha_blocks'],alloc_one_run=[r['timing'][method]['allocator_bytes_one_run'] for r in runs])
        outcome[name]=dict(**prices[name],timing=modes,negative_per_run=runs[0]['rejected'],go=runs[0]['go'],zstd=runs[0]['zstd'])
    (output/'timing.json').write_text(json.dumps(outcome,indent=2)+'\n')
    return outcome


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('fixtures',type=Path);cli.add_argument('output',type=Path)
    cli.add_argument('--rounds',type=int,default=15);cli.add_argument('--cpu',type=int);a=cli.parse_args()
    v=run(a.fixtures,a.output,a.rounds,a.cpu)
    print({k:{n:round(v[k]['timing'][n+'/wire-full']['median_ns']/1e6,3) for n in ('balanced','unit','optimal-tariff')} for k in v})
