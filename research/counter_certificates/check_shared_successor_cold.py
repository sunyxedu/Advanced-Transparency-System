"""Read both emitted transports in fresh configurations; substitute genuine historical inputs and mutate authenticated evidence."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_shared_native_histories import ROOT
import external_prefix_caps as caps
import extended_successor as ex
import shared_window_codec as codec
from shared_window_service import pack_questions,read_questions
import single_successor_service as service
import single_successor_source as source


def detached(case,role,request,reply):
    cfg=service.installed(case,role)
    public=Path('tmp/horizon-projection-2026-11-21')
    files=[public/(case+'128')/'trust',public/'final-binary_issuances.id',source.ROOT/'approved/successor_source.id',
           source.BH/'approved/flat_sorted_source.id',cfg.host,cfg.notes]
    if role!='ordinary':files.append(public/'final-registered_rows.id')
    with TemporaryDirectory() as temp:
        for path in files:
            dest=Path(temp)/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(path.resolve())
        cmd=[sys.executable,Path(__file__).with_name('shared_successor_reader.py').resolve(),case,role,
             request.resolve(),reply.resolve()]
        return subprocess.run(cmd,cwd=temp,capture_output=True)


def winners(data,method):
    if method=='mixed':return [v['label'] for v in sorted(data['top'],key=lambda v:v['cold'])[:1]]
    candidates={label:v for label,v in data.items() if 'cold' in v}
    labels=[min(candidates,key=lambda k:candidates[k]['cold'])]
    if method=='rolling':
        extended={k:v for k,v in candidates.items() if k!='original-shared-raw'}
        if extended:labels.append(min(extended,key=lambda k:extended[k]['cold']))
    return list(dict.fromkeys(labels))


def flip(data):
    assert data
    return bytes([data[0]^1])+data[1:]


def modified(msg):
    tag=msg[0]
    altered=deepcopy(msg);signed=caps.decode(altered[2])
    if type(signed[0]) is dict:
        signed[0]['timestamp']+=1
    else:
        note=bytearray(signed[0]);i=note.rfind(b'=',0,len(note)-1)
        i=i-3 if i>=3 else len(note)-6
        note[i]=ord('B') if note[i]==ord('A') else ord('A');signed[0]=bytes(note)
    altered[2]=caps.encode(signed)
    yield 'signed-origin',altered
    if tag==b'QXfullB1':
        part=msg[3]
        if part[7]:v=deepcopy(msg);v[3][7][0]=flip(v[3][7][0]);yield 'output-body',v
        if part[8]:v=deepcopy(msg);v[3][8]=flip(v[3][8]);yield 'hidden-hash',v
        if part[6]:v=deepcopy(msg);v[3][6]+=b'\xff';yield 'group-splits',v
    elif tag==b'QXmixSC1':
        part=msg[3][3]
        if part[10]:v=deepcopy(msg);v[3][3][10][0]=flip(v[3][3][10][0]);yield 'output-body',v
        if part[11]:v=deepcopy(msg);v[3][3][11]=flip(v[3][3][11]);yield 'hidden-hash',v
        if part[1]:v=deepcopy(msg);v[3][3][1]+=b'\xff';yield 'partition',v
        inner=part[9]
        compact,ff=ex.unpack(inner)
        if ff[6]:
            v=deepcopy(msg);ff[6]=flip(ff[6]);v[3][3][9]=ex.packed(ff,compact);yield 'cross-source-sibling',v
    elif tag==b'SCshare1':
        part=msg[3][3][3]
        if type(part) is bytes:
            compact,fields=ex.unpack(part)
            for f,label in [(0,'seed-or-span'),(4,'hidden-hash'),(5,'opaque-branch'),(6,'chronological-helper'),(7,'terminal-proof')]:
                if fields[f]:
                    ff=list(fields);ff[f]=flip(ff[f]);v=deepcopy(msg);v[3][3][3]=ex.packed(ff,compact);yield label,v


def run(case,n,role,cohorts,methods,negative):
    base=ROOT/(case+str(n));requests=base/('mixed-'+role)
    dst=base/('detached-'+role);dst.mkdir(parents=True,exist_ok=True)
    log=dst/'verified.json';record=json.loads(log.read_text()) if log.exists() else {}
    tests={}
    for method in methods:
        loc=base/({'native':'native','rolling':'rolling','mixed':'mixed-'+role}[method])
        matrix=json.loads((loc/('verified.json' if method=='rolling' else 'checked.json')).read_text())
        for cohort,data in matrix.items():
            if cohorts and cohort not in cohorts:continue
            qfile=requests/(cohort+'-request');expected=(requests/(cohort+'-answers')).read_bytes()
            for label in winners(data,method):
                pre=label if method=='mixed' else cohort+'-'+label
                for form in ('sw','br'):
                    path=loc/(pre+'.'+form)
                    reply=detached(case,role,qfile,path)
                    assert reply.returncode==0,(path,reply.stderr[-1000:])
                    assert reply.stdout==expected,(path,'changed original returned positions or raw bytes')
                    record[method+'/'+pre+'/'+form]=dict(answers=len(caps.decode(expected)),bytes=path.stat().st_size,
                        response_sha256=sha256(path.read_bytes()).hexdigest(),answer_vector_sha256=sha256(expected).hexdigest())
                if negative:
                    msg=codec.decode((loc/(pre+'.sw')).read_bytes())
                    for label,other in modified(msg):
                        key=method+'/'+label
                        if key in tests:continue
                        wt=dst/'corrupt-response';wt.write_bytes(codec.encode(other)[0])
                        x=detached(case,role,qfile,wt);assert x.returncode!=0,(key,'accepted corruption')
                        tests[key]=x.stderr.decode().splitlines()[-1]
                    if 'wrong-old-map' not in tests:
                        q=read_questions(codec.decode(qfile.read_bytes()))
                        index=next((j for j,row in enumerate(q) if 0<row[0]<max(v[0] for v in q) and row[-1] is not None),None)
                        if index is not None:
                            for f,label in [(2,'wrong-old-raw'),(-1,'wrong-old-map')]:
                                qq=[list(row) for row in q];coordinate=1 if f==2 else 0
                                for row in qq:
                                    if row[coordinate]==q[index][coordinate] and row[f] is not None:
                                        row[f]=flip(row[f])
                                rq=dst/'corrupt-request';rq.write_bytes(codec.encode(pack_questions(qq))[0])
                                x=detached(case,role,rq,loc/(pre+'.sw'));assert x.returncode!=0,label
                                tests[label]=x.stderr.decode().splitlines()[-1]
                print(case,role,method,cohort,pre,len(caps.decode(expected)),flush=True)
            log.write_text(json.dumps(record,indent=2)+'\n')
    if tests:
        path=dst/'negative.json';prev=json.loads(path.read_text()) if path.exists() else {}
        path.write_text(json.dumps(dict(prev,**tests),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int);p.add_argument('--role',default='ordinary')
    p.add_argument('--methods',nargs='+',default=['native','rolling','mixed']);p.add_argument('--cohort',action='append')
    p.add_argument('--negative',action='store_true')
    a=p.parse_args();run(a.case,a.n,a.role,a.cohort,a.methods,a.negative)
