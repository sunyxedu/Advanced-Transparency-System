"""Replay complete source bytes in a fresh process and compare projected and direct indexed historical results."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from copy import deepcopy
import subprocess
import sys

from check_shared_native_histories import obtain
from check_shared_window_genesis import config
import external_prefix_caps as caps
import grammar_signed_window_service as service
from public_repair_service import unwire,wire


def cold(case,request,packet):
    _,trust,_,wasm,driver,go=config(case)
    values,stats=service.read(trust,wasm,driver,go,request,packet)
    return dict(answers=sha256(caps.encode(values)).hexdigest(),stats=stats)


def run(case,folder):
    data=obtain(case,144 if case=='go' else 464)
    root=folder/case;root.mkdir(parents=True,exist_ok=True)
    result={}
    for tier in ('count','report'):
        req,packets,expected,source=service.prepare(data,tier)
        qpath=root/(tier+'.req');qpath.write_bytes(req)
        value=sha256(caps.encode(expected)).hexdigest()
        modes={}
        for mode,packet in packets.items():
            path=root/(tier+'-'+mode+'.wire');path.write_bytes(packet)
            cmd=[sys.executable,__file__,case,'--request',str(qpath),'--packet',str(path)]
            received=json.loads(subprocess.run(cmd,capture_output=True,check=True).stdout)
            assert received['answers']==value
            modes[mode]=dict(bytes=len(packet),sha256=sha256(packet).hexdigest(),**received['stats'])
        # Check a different public native pin and a corrupt legacy raw head
        # in separate receiver invocations. The honest packet is unchanged.
        failures=[]
        for field in (2,7):
            bad=caps.decode(req)
            pos=next(i for i,r in enumerate(bad[2]) if r[1]==bad[1][-1])
            epoch=bad[2][pos][0]
            for r in bad[2]:
                if r[0]==epoch:r[field]=bytes(32)
            p=root/(tier+f'-bad-{field}.req');p.write_bytes(caps.encode(bad))
            out=subprocess.run([sys.executable,__file__,case,'--request',str(p),'--packet',
                    str(root/(tier+'-project.wire'))],capture_output=True)
            assert out.returncode!=0;failures.append(out.stderr.decode().splitlines()[-1])
        original=unwire(packets['project'])
        for what in ('claim','source','signed-link'):
            candidate=deepcopy(original)
            if what=='claim':
                if tier=='count':
                    for i,r in enumerate(caps.decode(req)[2]):
                        if r[5]>r[4]:
                            v=candidate[-1][i]
                            candidate[-1][i]=v-1 if v else 1
                            break
                else:
                    i=next(i for i,v in enumerate(candidate[-1]) if type(v) is list and v)
                    candidate[-1][i]=candidate[-1][i][:-1]
            elif what=='source':
                val=candidate[-2]
                candidate[-2]=val[:-1]+bytes([val[-1]^1])
            else:
                val=candidate[4][1]
                assert val
                candidate[4][1]=bytes([val[0]^1])+val[1:]
            p=root/(tier+'-bad-'+what+'.wire');p.write_bytes(wire(candidate))
            out=subprocess.run([sys.executable,__file__,case,'--request',str(qpath),'--packet',str(p)],capture_output=True)
            assert out.returncode!=0
            failures.append(out.stderr.decode().splitlines()[-1])
        result[tier]=dict(modes=modes,held_pin_rejections=failures,verification_digest=value,
                          request_bytes=len(req),**source)
    (root/'checked.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('--folder',type=Path,default=Path('tmp/grammar-window-projection-2026-11-23'))
    parser.add_argument('--request',type=Path);parser.add_argument('--packet',type=Path)
    a=parser.parse_args()
    if a.packet:print(json.dumps(cold(a.case,a.request.read_bytes(),a.packet.read_bytes())))
    else:
        out=run(a.case,a.folder)
        print(json.dumps({k:{m:v['bytes'] for m,v in row['modes'].items()} for k,row in out.items()}))
