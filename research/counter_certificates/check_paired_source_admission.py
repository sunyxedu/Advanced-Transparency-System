"""Independently reject mismatched proof profiles and old pins, and record paired stock verification timings."""

import argparse
from copy import deepcopy
import json
import os
from statistics import median
import subprocess

from check_paired_history_service import DATA,detached
from licensed_projection_receiver import decode
import paired_source_backends as source
import shared_window_codec as codec
from shared_window_service import pack_questions,read_questions


def run(case):
    n,_=source.CASES[case];folder=source.ROOT/(case+str(n));rates={};failures={}
    for name in ['carry','ordinary','successor','compact31']:
        image,stark,g=source.files(case,name);samples={m:[]for m in ('stark','groth16')}
        pin=min(os.sched_getaffinity(0))
        done=subprocess.run(['taskset','-c',str(pin),source.BACKENDS,'bench',image,stark,g,'11'],capture_output=True,text=True,check=True)
        for line in done.stdout.splitlines():
            mode,clock=line.split();samples[mode].append(int(clock))
        assert all(len(v)==11 for v in samples.values())
        rates[name]=dict(verification_median_ns={m:median(v)for m,v in samples.items()},core=pin,paired_repetitions=11)
    req=DATA/(case+str(n))/'ordinary/sparse/request';q=read_questions(codec.decode(req.read_bytes()));dst=folder/'negatives';dst.mkdir(exist_ok=True)
    for m,other in [('stark','groth16'),('groth16','stark')]:
        file=folder/m/'sparse/ordinary-br11.wire'
        answer=detached(case,other,'ordinary',req,file,[])
        assert answer.returncode!=0
        failures[m+'-as-'+other]=answer.stderr.decode().splitlines()[-1]
    file=folder/'groth16/sparse/ordinary-br11.wire';obj=decode(file.read_bytes())
    for which in ['old-map','old-raw','genuine-seal','original-signature']:
        if which.startswith('old-'):
            field=-1 if which=='old-map' else 2;axis=0 if field==-1 else 1
            qs=deepcopy(q);row=next(v for v in qs if v[0]==1)
            for r in qs:
                if r[axis]==row[axis]:r[field]=bytes([r[field][0]^1])+r[field][1:]
            altered=dst/(which+'.req');altered.write_bytes(codec.encode(pack_questions(qs))[0]);pkt=file
        else:
            changed=deepcopy(obj);altered=req;pkt=dst/(which+'.wire')
            if which=='genuine-seal':
                b=bytearray(changed[2]);b[min(80,len(b)-1)]^=1;changed[2]=bytes(b)
            elif type(changed[3][0]) is list:changed[3][0][1]+=1
            else:
                b=bytearray(changed[3][0]);b[-6]=ord('B') if b[-6]==ord('A') else ord('A');changed[3][0]=bytes(b)
            pkt.write_bytes(codec.encode(changed)[0])
        outcome=detached(case,'groth16','ordinary',altered,pkt,[])
        assert outcome.returncode!=0
        failures[which]=outcome.stderr.decode().splitlines()[-1]
    data=dict(rates=rates,rejections=failures)
    (folder/'admission.json').write_text(json.dumps(data,indent=2)+'\n')
    print(case,data,flush=True)


if __name__=='__main__':
    arg=argparse.ArgumentParser(description=__doc__);arg.add_argument('case',choices=source.CASES);run(arg.parse_args().case)
