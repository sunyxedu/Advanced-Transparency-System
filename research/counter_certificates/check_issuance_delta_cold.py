"""Apply request-side incidence and raw fields to completed original-directory packets without another source production pass."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json

from check_licensed_record_projection import ROOT,isolated
from check_shared_native_histories import ROOT as SOURCES
import external_prefix_caps as caps
import licensed_projection_receiver as reader
import request_issuance_delta as side
import shared_window_codec as codec
from shared_window_service import pack_questions,read_questions


def run(case,n,cohorts):
    where=ROOT/(case+str(n))/'ordinary';report={}
    summary=where/'side-controls.json'
    if summary.exists():report=json.loads(summary.read_bytes())
    original=json.loads((where/'checked.json').read_bytes())
    for name in cohorts:
        last=len(original[name]['held_issuer_sizes'])
        folder=where/name;rq=folder/'request';questions=read_questions(codec.decode(rq.read_bytes()))
        expected=(SOURCES/(case+str(n))/'mixed-ordinary'/(name+'-answers')).read_bytes();out={}
        for original,tag in [('original-dir',b'LPknownD'),('native-full-per-key',b'LPknownH'),('native-full-common',b'LPknownH')]:
            for role in ('fresh','installed'):
                old=folder/(original+'-ordinary-'+role+'.sw');obj=reader.decode(old.read_bytes())
                candidate=side.packet(tag,obj[4],last,questions,encode=True)
                assert side.packet(tag,candidate,last,questions,encode=False)==obj[4]
                updated=[tag,*obj[1:4],candidate]
                a,b=reader.formats(updated);key=original+'/'+role;dest=folder/(original+'-side-'+role)
                cache=where/'trusted-housekeeping' if role=='installed' else None
                for ext,data in [('sw',a),('br',b)]:
                    file=dest.with_suffix('.'+ext);file.write_bytes(data)
                    call=isolated('read',case,'ordinary',file,request=rq,retained=cache)
                    assert call.returncode==0,(key,call.stderr[-850:]);assert call.stdout==expected,key
                before=min(old.stat().st_size,old.with_suffix('.br').stat().st_size)
                p=dict(old=before,standard=len(a),brotli11=len(b),bytes=min(len(a),len(b)),
                       literal_saving=len(caps.encode(obj[4]))-len(caps.encode(candidate)))
                if role=='fresh' and original=='native-full-per-key' and name=='sparse':
                    altered=deepcopy(questions)
                    for v in altered:
                        if v[0]==1:v[-1]=bytes([v[-1][0]^1])+v[-1][1:]
                    rq2=folder/'different-pinned-root';rq2.write_bytes(codec.encode(pack_questions(altered))[0])
                    call=isolated('read',case,'ordinary',dest.with_suffix('.sw'),request=rq2)
                    assert call.returncode!=0
                    p['corrupt_asserted_root']=call.stderr.decode().splitlines()[-1]
                out[key]=p
        report[name]=out;summary.write_text(json.dumps(report,indent=2)+'\n')
        print(case,n,name,{k:(v['bytes'],v['literal_saving']) for k,v in out.items()},flush=True)


if __name__=='__main__':
    c=argparse.ArgumentParser(description=__doc__);c.add_argument('case');c.add_argument('n',type=int)
    c.add_argument('--cohorts',nargs='+',default=('sparse','all'));a=c.parse_args();run(a.case,a.n,a.cohorts)
