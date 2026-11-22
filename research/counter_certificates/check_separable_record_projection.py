"""Verify the independently optimal release transcript, all result bodies, and fully charged original authority."""

import argparse
from hashlib import sha256
from itertools import product
import json
from math import prod

from check_licensed_record_projection import ROOT,isolated
from check_run_large_queries import distinct_routes
from check_shared_native_histories import ROOT as INPUT
import external_prefix_caps as caps
from licensed_record_projection import Workload
import licensed_projection_receiver as rx
from original_extension_indexes import build_case
import separable_record_projection as local
import shared_window_codec as codec
from shared_window_service import read_questions


def run(case,n):
    s=build_case(case,n);kind='ordinary';folder=ROOT/(case+str(n))/kind
    cache=folder/'trusted-housekeeping';claim=s.receipts[kind].read_bytes()
    report={}
    for name in ['sparse','all']:
        d=folder/name;request=d/'request';q=read_questions(codec.decode(request.read_bytes()))
        gold=(INPUT/(case+str(n))/'mixed-ordinary'/(name+'-answers')).read_bytes()
        with distinct_routes():work=Workload(s,q)
        results={}
        for packed in (False,True):
            with distinct_routes():packet,metadata=local.plan(work,independent_compression=packed)
            fees=metadata.pop('all_prices')
            assert len(caps.encode(packet))==metadata['fixed_header']+sum(min(v)for v in fees)
            samples=[list(dict.fromkeys((p[0],min(p),p[-1])))for p in fees]
            assert min(map(sum,product(*samples)))==metadata['additive_bytes']
            metadata['frame_choice_count']=[len(p)for p in fees]
            metadata['cartesian_product']=prod(len(p) for p in fees)
            metadata['plans_priced']=sum(len(p)for p in fees)
            for origin,cert,sig,context in [('fresh',claim,work.evidence,None),('installed',b'',b'',cache)]:
                obj=[b'LPframes',kind,cert,sig,packet];z,b=rx.formats(obj)
                label=('block-codec' if packed else 'literal')+'-'+origin
                for ext,msg in [('sw',z),('br',b)]:
                    path=d/('separate-'+label+'.'+ext);path.write_bytes(msg)
                    checked=isolated('read',case,kind,path,request=request,retained=context)
                    assert checked.returncode==0,(path,checked.stderr[-900:]);assert checked.stdout==gold
                results[label]=dict(bytes=min(len(z),len(b)),standard=len(z),brotli11=len(b),
                                    exact=metadata,sha256=sha256(min((z,b),key=len)).hexdigest())
        report[name]=results;(folder/'separable.json').write_text(json.dumps(report,indent=2)+'\n')
        print(case,n,name,{k:(v['bytes'],v['exact']['plans_priced'],v['exact']['cartesian_product']) for k,v in results.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    x=p.parse_args();run(x.case,x.n)
