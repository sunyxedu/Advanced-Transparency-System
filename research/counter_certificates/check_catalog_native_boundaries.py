"""Check cold trust boundaries and measure isolated whole-process high-water memory per arm."""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from check_catalog_native_verify import OUT


def read_n(data,p):
    result=0
    for shift in range(0,64,7):
        v=data[p];p+=1;result|=(v&127)<<shift
        if v<128:
            return result,p
    raise ValueError('bad trusted fixture integer')


def skip_signature(data,p):
    size,p=read_n(data,p)
    return p+size+64


def upstream_prefix(data):
    p=skip_signature(data,9)
    _,p=read_n(data,p)
    _,p=read_n(data,p)
    size,p=read_n(data,p)
    return data[:8]+data[9:p+size]


def run(case,core):
    output=OUT/case
    full=json.loads((output/'manifest.json').read_text())
    kernel=OUT/'kernel'
    grouped=defaultdict(list)
    by={}
    for rec in full:
        grouped[rec['Arm']].append(dict(rec,Path='../'+rec['Path']))
        by[rec['Arm'],rec['Epoch']]=rec
    common=0
    for e in {r['Epoch'] for r in full if r['Pair']}:
        for kind in ('planner','pair'):
            alternatives=[by[f'{kind}/{policy}/common',e] for policy in ('min-height','alphabetic-pairs','avl-join')]
            wires=[(output/r['Path']).read_bytes() for r in alternatives]
            assert len({upstream_prefix(b) for b in wires})==1 and len({len(b) for b in wires})==1
            if kind=='planner':
                assert len({b[:8]+b[9:] for b in wires})==1
            common+=1
    groups={name:[] for name in grouped}
    with TemporaryDirectory(dir=output) as td:
        folder=Path(td);manifest=folder/'manifest.json';mem=folder/'rss'
        for k in range(3):
            for name,rows in sorted(grouped.items(),reverse=bool(k%2)):
                manifest.write_text(json.dumps(rows))
                subprocess.run(['/usr/bin/time','-f','%M','-o',mem,kernel.resolve(),manifest.resolve(),'1'],
                               check=True,stdout=subprocess.DEVNULL)
                groups[name].append(int(mem.read_text().strip()))
        errors={}
        def reject(label,rec,data,message):
            (folder/'negative.wire').write_bytes(data)
            manifest.write_text(json.dumps([dict(rec,Path='negative.wire')]))
            checked=subprocess.run([kernel.resolve(),manifest.resolve(),'1'],capture_output=True)
            assert checked.returncode!=0 and message.encode() in checked.stderr, (label,checked.stderr[:240])
            errors[label]=message
        rec=next(v for v in full if v['Arm']=='pair/min-height/own')
        clean=(output/rec['Path']).read_bytes()
        data=bytearray(clean);data[skip_signature(clean,9)-1]^=1
        reject('changed_prior_signature',rec,data,'unaccepted actual signed release')
        reject('different_prior_release',dict(rec,OldRaw=rec['OldRaw']+1),clean,'different enrolled old raw or normalized cutoff')
        reject('unrelated_trial_target',dict(rec,Target='00'*32),clean,'target or source coverage')
        reject('additional_shape_bytes',rec,clean+b'\0','unused wire bytes')
        delta=next(v for v in full if not v['Pair'])
        original=(output/delta['Path']).read_bytes()
        reject('replacement_mapper_rows',dict(delta,Auth='00'*32),original,'unapproved original mapper projection')
        cursor=skip_signature(original,skip_signature(original,9))
        m,cursor=read_n(original,cursor)
        cursor+=32*m
        count,cursor=read_n(original,cursor)
        size,cursor=read_n(original,cursor)
        assert count and size
        data=bytearray(original);data[cursor+size//2]^=1
        reject('altered_raw_extension',delta,data,'wrong original raw extension')
        for e in [r['Epoch'] for r in full if r['Arm']=='planner/avl-join/own']:
            avl=by['planner/avl-join/own',e]
            minimum=by['planner/min-height/own',e]
            packet=bytearray((output/minimum['Path']).read_bytes());packet[8]=4
            if len(packet)<(output/avl['Path']).stat().st_size:
                reject('unopened_AVL_rotation',avl,packet,'missing native planner children')
                break
    result=dict(core=core,byte_equal_three_method_common_frontiers=common,
                isolated_peak_rss_kib={k:median(v) for k,v in groups.items()},peak_rss_samples=groups,
                rejections=errors,definition='fresh Go process per arm; one warm-up plus one measured pass; includes runtime and file buffers')
    (output/'isolated.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,len(groups),len(errors),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('cases',nargs='+',choices=('sabre464','sabre','go49152'));p.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    a=p.parse_args();os.sched_setaffinity(0,{a.core})
    for case in a.cases:
        run(case,a.core)
