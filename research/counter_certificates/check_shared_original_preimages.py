"""Measure cross-index sibling reconstruction on the same genuine history selection and identical source receipts."""

import argparse
from hashlib import sha256
import json

from check_alphabetic_menu_large import sha_meter
from check_mixed_successor_histories import authority,env_body
from check_run_large_queries import distinct_routes
from check_shared_native_histories import ROOT
from check_shared_successor import material
from check_shared_successor_cold import detached,modified
import external_prefix_caps as caps
import mixed_successor_histories as mixed
from native_crossover_reader import carriage
import shared_native_histories as native
import shared_window_codec as codec
from shared_window_service import pack_questions


def run(case,n):
    s,ix,bh,cert,img,bhid=material(case,n)
    pos=native.key_positions(s.labels)
    out=ROOT/(case+str(n))/'helper-control';out.mkdir(parents=True,exist_ok=True)
    q=s.requests['ordinary'][::49];names=sorted(native.tasks(q))[::2]
    golden=caps.decode((ROOT/(case+str(n))/'mixed-ordinary/all-answers').read_bytes())[::49]
    request=out/'request';request.write_bytes(codec.encode(pack_questions(q))[0]);gold=caps.encode(golden)
    sc=authority(s,ix,case,n,'ordinary',bh,cert,img,bhid)
    costs={};negative={}
    for optimize in (False,True):
        for helpers in (False,True):
            label=('optimal' if optimize else 'minimal')+('-share' if helpers else '-independent')
            with distinct_routes():
                body,work=mixed.build(s,ix,'ordinary',q,names,'per-key',pos,compact=True,use_helpers=helpers,optimize=optimize)
                with sha_meter() as meter:ans,reader=mixed.read(sc,s.sources['ordinary'],q,body)
            assert [sha256(caps.encode(z)).digest() for z in ans]==golden
            warm=codec.encode(body)[0];(out/(label+'.warm')).write_bytes(warm)
            z,b,_=carriage(env_body(s,'ordinary',q,cert,bh,body))
            for typ,wire in [('sw',z),('br',b)]:
                tmp=out/(label+'.'+typ);tmp.write_bytes(wire)
                check=detached(case,'ordinary',request,tmp);assert check.returncode==0 and check.stdout==gold,(check.stderr[-600:],tmp)
            if helpers:
                decoded=codec.decode(z)
                for kind,alt in modified(decoded):
                    if kind not in ('hidden-hash','cross-source-sibling') or kind in negative:continue
                    bad=out/('wrong-'+kind);bad.write_bytes(codec.encode(alt)[0])
                    failures=detached(case,'ordinary',request,bad)
                    assert failures.returncode!=0,(case,n,kind)
                    negative[kind]=failures.stderr.decode().splitlines()[-1]
            costs[label]=dict(warm=len(warm),standard=len(z),brotli11=len(b),sha_blocks=meter['blocks'],**work,**reader)
    report=dict(questions=len(q),answer_vector_sha256=sha256(gold).hexdigest(),rows=costs,rejections=negative)
    (out/'checked.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    x=p.parse_args();run(x.case,x.n)
