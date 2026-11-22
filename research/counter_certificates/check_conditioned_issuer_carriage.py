"""Give the conditional raw/date codec to genuine successor and capped validity competitors on the same cold history questions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_licensed_record_projection import ROOT
from check_shared_native_histories import ROOT as CHAIN
from check_shared_window_genesis import config
from conditioned_issuer_carriage import convert
import external_prefix_caps as caps
import licensed_projection_receiver as transport
from original_extension_indexes import build_case
import shared_successor_reader as successor
import shared_window_codec as codec
import shared_window_genesis_head as signed
from shared_window_service import read_questions
from single_successor_source import ROOT as SUCC,BH as PARENT
import validity_cold_receiver as valid


def inputs(case,n,name):
    chain=CHAIN/(case+str(n))/'rolling'
    for path in chain.glob(name+'-*.sw'):yield 'successor',path
    source=valid.PUBLIC/case/str(n)
    label='ordinary-'+('rare_latest_and_absence' if name=='sparse' else name)+'-'
    for profile in ('compact31','compact23'):
        for p in (source/profile).glob(label+'*.sw'):yield profile,p


def check(case,profile,request,response):
    store,_,_,_,_,notes=config(case)
    public=[store/'trust',store.parent/'final-binary_issuances.id',valid.HOST,notes]
    if profile=='successor':public.extend([SUCC/'approved/successor_source.id',PARENT/'approved/flat_sorted_source.id'])
    else:public.extend([valid.BH,valid.BASE,valid.IMAGES[profile]])
    with TemporaryDirectory() as tmp:
        for f in set(public):
            dest=Path(tmp)/f;dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(f.resolve())
        return subprocess.run([sys.executable,Path(__file__).resolve(),'reader',case,'0',profile,str(request.resolve()),str(response.resolve())],
                              cwd=tmp,capture_output=True)


def run(case,n):
    s=build_case(case,n);signal=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    home=ROOT/(case+str(n))/'ordinary';results={}
    for label in ('sparse','all'):
        req=home/label/'request';q=read_questions(codec.decode(req.read_bytes()))
        gold=(CHAIN/(case+str(n))/'mixed-ordinary'/(label+'-answers')).read_bytes()
        rows={};top={}
        for profile,p in inputs(case,n,label):
            message=transport.decode(p.read_bytes());new=convert(message,q,signal,encode=True)
            a,b=transport.formats(new)
            key=profile+'-'+p.stem;old=min(p.stat().st_size,p.with_suffix('.br').stat().st_size)
            rows[key]=dict(fresh=min(len(a),len(b)),old=old,standard=len(a),brotli11=len(b))
            if profile not in top or rows[key]['fresh']<rows[top[profile][0]]['fresh']:top[profile]=(key,a,b)
        for profile,(key,a,b) in top.items():
            for ext,blob in [('sw',a),('br',b)]:
                path=home/label/('common-'+key+'.'+ext);path.write_bytes(blob)
                ret=check(case,profile,req,path)
                assert ret.returncode==0,(key,ret.stderr[-900:]);assert ret.stdout==gold,key
        results[label]=dict(arms=rows,winners={k:key for k,(key,_,_) in top.items()})
        (home/'other-sources.json').write_text(json.dumps(results,indent=2)+'\n')
        print(case,n,label,{k:(rows[key]['old'],rows[key]['fresh']) for k,(key,_,_) in top.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action');p.add_argument('case');p.add_argument('n',type=int)
    p.add_argument('other',nargs='*');args=p.parse_args()
    if args.action=='build':run(args.case,args.n)
    else:
        profile,rq,reply=args.other
        req=Path(rq).read_bytes();q=read_questions(codec.decode(req));message=transport.decode(Path(reply).read_bytes())
        _,trust,_,_,_,notes=config(args.case)
        standard=codec.encode(convert(message,q,message[2],encode=False,origin=trust.origin,go=notes))[0]
        ans=(successor.verify(args.case,'ordinary',req,standard) if profile=='successor' else
             valid.read(args.case,'ordinary',profile,req,standard))
        sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in ans]))
