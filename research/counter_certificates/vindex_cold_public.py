"""Public historical-window control for the signed GopherWatch VIndex v0.1.0 deployment."""

from base64 import b64decode,b64encode
from hashlib import sha256
import json
from pathlib import Path
from shutil import copyfile,which
from subprocess import run

import requests
from packed_digit_runs import require


PUBLIC='https://vindex.gopherwatch.org/'
VERSION='v0.1.0'
REV='385594afb02457120b4aac14c7e1e69246a3045f'
CHECKSUM='h1:Nf1c5RwR5c9Xx59SxZ1zq6YS51LjqXt7ZBTZFOKXKi0='


def build(folder):
    target=folder/'build'
    target.mkdir(exist_ok=True,parents=True)
    (target/'go.mod').write_text('module example.org/verified-gopherwatch-control\n\ngo 1.27.0\n\nrequire github.com/transparency-dev/incubator v0.1.0\n')
    copyfile(Path(__file__).with_name('deployed_vindex_windows.go.in'),target/'main.go')
    tool=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    go=tool if tool.exists() else which('go') or '/usr/local/go/bin/go'
    src=json.loads(run([go,'mod','download','-json','github.com/transparency-dev/incubator@'+VERSION],capture_output=True,check=True).stdout)
    require(src['Sum']==CHECKSUM and src.get('Origin',{}).get('Hash',REV)==REV,'unrecognized deployed public source')
    run([go,'build','-mod=mod','-p','3','-o','native','.'],cwd=target,check=True)
    return target/'native'


def call(binary,mode,cut,root,proofs,path=None):
    wire=dict(Mode=mode,Cut=cut,Root=root.hex(),Proofs=proofs,Path=path)
    checked=run([binary],input=json.dumps(wire).encode(),capture_output=True)
    require(checked.returncode==0,'deployed VIndex signature, paths or original SumDB signature rejected')
    return json.loads(checked.stdout)


def get_snapshot(folder,keys,cut,root,binary):
    folder.mkdir(parents=True,exist_ok=True)
    proofs={}
    for key in keys:
        name=sha256(key.encode()).hexdigest()
        p=folder/name
        if not p.exists():
            data=requests.get(PUBLIC+'vindex/lookup/'+name,timeout=20);data.raise_for_status();p.write_bytes(data.content)
        proofs[key]=json.loads(p.read_bytes())
    report=folder/'verified'
    if report.exists():
        current=call(binary,'offline',cut,root,proofs,json.loads(report.read_bytes())['Path'])
    else:
        current=call(binary,'fetch',cut,root,proofs)
        report.write_text(json.dumps(current))
    return proofs,current


def encode_increasing(ps):
    out=bytearray();old=-1
    for p in ps:
        require(type(p) is int and old<p<1<<64,'invalid genuine posting')
        d=p-old-1
        while d>=128:
            out.append((d&127)|128);d>>=7
        out.append(d);old=p
    return bytes(out)


def decode_increasing(raw):
    shift=d=0;ret=[];last=-1
    for b in raw:
        require(shift<=63,'overlong deployment ordinal')
        d|=(b&127)<<shift
        if b&128:
            shift+=7
        else:
            require(not shift or b!=0,'noncanonical posting integer')
            last+=d+1; require(last<1<<64,'position outside deployment domain')
            ret.append(last);d=shift=0
    require(not shift,'truncated deployment ordinal')
    return ret


def compact(proofs,report,root):
    blobs=[];common=None
    for key,p in sorted(proofs.items()):
        fields=[b64decode(p['output_log_cp']),b64decode(p['output_log_leaf']),[bytes(w) for w in p['output_log_proof']]]
        require(common is None or common==fields,'public responses from different original checkpoints')
        common=fields
        items=[[v['label_bit_len'],bytes.fromhex('') if v['label_path'] is None else b64decode(v['label_path']),bytes(v['hash'])] for v in p['index_proof']]
        blobs.append([encode_increasing(p['index_value'] or []),items])
    return [common,blobs,root,[b64decode(w) for w in report['Path']]]


def deployed_answers(evidence,requests,cut,binary):
    common,rows,root,path=evidence
    checkpoint,leaf,siblings=common
    keys=sorted({w.key for w in requests if w.lo<w.hi})
    require(len(keys)==len(rows),'incorrect deployment answer count')
    b64=lambda b:b64encode(b).decode()
    proofs={}
    for k,(encoded,nodes) in zip(keys,rows,strict=True):
        proofs[k]=dict(output_log_cp=b64(checkpoint),output_log_leaf=b64(leaf),output_log_proof=[list(x) for x in siblings],
                       index_value=decode_increasing(encoded),index_proof=[dict(label_bit_len=n,label_path=b64(p),hash=list(h)) for n,p,h in nodes])
    checked=call(binary,'offline',cut,root,proofs,[b64(x) for x in path]);positions=checked['Positions']
    return {cut:root},[[p for p in positions.get(w.key,[]) if w.lo<=p<w.hi] for w in requests]
