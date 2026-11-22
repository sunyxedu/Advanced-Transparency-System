"""Counterbalanced fresh-process generator and full compact-wire timings on one CPU."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
from shutil import which
import subprocess
import sys

from check_sampled_producer import ROOT, experiment, prepare


def interval(values):
    return dict(median=median(values),minimum=min(values),maximum=max(values))


def benchmark(core,rounds,*,individual=False):
    area,archives,_=experiment(individual)
    if rounds<1 or core not in os.sched_getaffinity(0):
        raise ValueError("expected a positive repeat count and an available CPU")
    area.mkdir(parents=True,exist_ok=True)
    go=which('go') or '/usr/local/go/bin/go'
    src=Path(__file__).with_name('sampled_producer_native')/'main.go'
    subprocess.run([go,'build','-trimpath','-o',area/'native-disk',src],check=True)
    if not (area/'fixture.json').is_file():
        prepare(individual)
    fixture=json.loads((area/'fixture.json').read_bytes())
    tasks=list(fixture['tasks'])
    policies=list(archives)
    py=Path(__file__).with_name('check_sampled_producer.py')
    env=dict(os.environ,PYTHONHASHSEED='0',GOMAXPROCS='1')
    stats={}
    records={}
    selection=['--individual'] if individual else []
    def input_checked(cmd,pin):
        return json.loads(subprocess.check_output(['taskset','-c',str(core),*map(str,cmd)],env=dict(env,SAMPLED_ARCHIVE_PIN=pin)))
    for iteration in range(rounds):
        ordered=policies[iteration%len(policies):]+policies[:iteration%len(policies)]
        if iteration%2: ordered.reverse()
        names=tasks[iteration:]+tasks[:iteration]
        for policy in ordered:
            name=f'{iteration}-{policy}'
            spec=archives[policy]
            store=fixture['policies'][policy]
            # Both live native entry points also verify this custody pin when reading the compressed store.
            assert sha256((ROOT/(spec+'.archive')).read_bytes()).hexdigest()==store['sha256']
            stage=[area/'native-disk',ROOT/(spec+'.archive'),area/'raw',3 if policy=='none' else 7,area,*names]
            compiled=input_checked(stage,store['sha256'])
            service=input_checked([sys.executable,py,policy,'--native','--rotation',iteration,*selection],store['sha256'])
            if iteration==0:
                reference=input_checked([sys.executable,py,policy,'--rotation',iteration,*selection],store['sha256'])
            else:
                reference=records[f'0-{policy}']['reference']
            for q in tasks:
                native=compiled['Tasks'][q]
                v=service['tasks'][q]
                original=reference['tasks'][q]
                assert native['SHA']==fixture['tasks'][q]['expected']
                assert v['digest']==original['digest'] and v['transmission']==original['transmission']
                assert all(m['Hashes']==original['rehashes'] and m['AllPages']==original['pages'] for m in native['Times'])
                if policy in ('full','zero-pruned'):
                    assert original['rehashes']==0
                if q in stats:
                    assert stats[q]==(v['digest'],v['transmission'])
                stats[q]=(v['digest'],v['transmission'])
            records[name]=dict(compiled=compiled,live_service=service,reference=reference)
            (area/(name+'.json')).write_text(json.dumps(records[name],sort_keys=True)+'\n')
            print('verified',name,flush=True)
    summary={}
    for policy in policies:
        results=[records[f'{i}-{policy}'] for i in range(rounds)]
        per={}
        for name in tasks:
            rs=[r['compiled']['Tasks'][name] for r in results]
            live=[r['live_service']['tasks'][name] for r in results]
            per[name]=dict(native_program_bytes=rs[0]['N'],transmission=live[0]['transmission'],proof_sha256=live[0]['digest'],
                           sibling_joins=rs[0]['Times'][0]['Hashes'],routing_pages=rs[0]['Times'][0]['RoutesPages'],
                           total_pages=rs[0]['Times'][0]['AllPages'])
            for k in ('Route','Frontier','Bodies','Total','CPU'):
                values=[median(v[k] for v in r['Times'])/1e6 for r in rs]
                per[name]['native_'+k.lower()+'_ms']=interval(values)
            for k in ('all','produce','compact','raw_link','transport'):
                per[name]['service_'+k+'_ms']=interval([r[k+'_seconds']*1000 for r in live])
        summary[policy]=dict(storage=fixture['policies'][policy],tasks=per,
                             native_disk_restore_ms=interval([r['compiled']['Restore']/1e6 for r in results]))
    common=(area/'raw').stat().st_size+32*(2*fixture['records']-fixture['records'].bit_count())
    for metrics in summary.values():
        metrics['framed_raw_plus_RFC_digest_words_plus_archive_bytes']=metrics['storage']['archive_bytes']+common
    out=dict(core=core,fresh_processes_per_policy=rounds,raw_body_bytes=fixture['shared_raw_body_bytes'],
             retained_raw_RFC_perfect_hash_bytes=32*(2*fixture['records']-fixture['records'].bit_count()),
             raw_file_bytes=(area/'raw').stat().st_size,original_approved_sorted_receipt=fixture['original_sorted_receipt_bytes'],
             signed_head=fixture['signed_size'],held_original_sizes=fixture['held_original_sizes'],
             native_compiler=subprocess.check_output([go,'version'],text=True).strip(),
             native_source_sha256=sha256(src.read_bytes()).hexdigest(),
             original_occurrence_refs=fixture['heads'][-1][1],
             archive_underlying='Genuine BHdisk03 archive read directly, file custody SHA checked, original zstd metadata inflated and all raw term digests restored.',
             machine=Path('/proc/cpuinfo').read_text().split('model name')[1].split('\n')[0].strip(' :\t'),
             source='Original policy rerun, raw pins checked, held B+ and BI at 0/16/20/128; 267 further B+ heads computed on unchanged grid.',
             transport='Common B+ producer Go to Python via pipes. Timed compact packet, RFC pins, global CBOR and zstd. Golden check outside timer.',
             profiles=summary)
    (area/'timing.json').write_text(json.dumps(out,indent=2)+'\n')
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--core',type=int,required=True)
    p.add_argument('--rounds',type=int,default=3)
    p.add_argument('--rebuild-fixture',action='store_true')
    p.add_argument('--individual',action='store_true')
    args=p.parse_args()
    if args.rebuild_fixture:
        prepare(args.individual)
    benchmark(args.core,args.rounds,individual=args.individual)
