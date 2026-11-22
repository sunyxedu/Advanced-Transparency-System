"""Replace the complete native-state witness by a validated optimal sparse opening; compare identical raw/key query bytes."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from check_extension_crossover import brotli_bytes
from check_language_handoff_service import detached
from check_source_cut_transport import BLOCKS,TAG,transform
import external_prefix_caps as caps
import language_handoff_service as service
from licensed_projection_receiver import decode,formats
import shared_window_codec as codec


def receipt_wire(receipt,j):
    if j is None:return receipt
    synthetic_header=b'\x01\x00\x00\x00'
    return b'LSword01'+bytes([j])+transform(synthetic_header+receipt,j)[4:]


def run(case,c,n):
    home=service.ROOT/(case+'-'+str(c)+'-'+str(n)+'-full');out=service.ROOT/(case+'-'+str(c)+'-'+str(n)+'-sparse');out.mkdir(exist_ok=True)
    seed=service.ROOT/(case+str(c)+'-seed');sparse=(seed/'memory.sparse').read_bytes()
    m=json.loads((home/'producer.json').read_bytes());q=home/'request';gold=(home/'gold').read_bytes();res={}
    for role in ('language','language-old-BI'):
        obj=decode((home/(role+'.wire')).read_bytes());proof=obj[1];obj[2]=sparse;obj[-1]='sparse'
        prices={};best=None
        for j in [None,*range(len(BLOCKS))]:
            obj[1]=receipt_wire(proof,j)
            sw,br=formats(obj);prices[str(j)]=[len(sw),len(br)]
            selected=min((sw,br),key=len)
            if best is None or len(selected)<len(best):best=selected
        packet=out/(role+'.wire');packet.write_bytes(best);stats=out/(role+'-audit.json')
        t=perf_counter();call=detached(case,role,q,packet,m['dates'],stats)
        assert call.returncode==0,(case,call.stderr[-900:]);assert call.stdout==gold
        measured=json.loads(stats.read_bytes())
        assert measured['derived_terminal']==m['truthful_source'] and measured['later_original_bi']==m['canonical_native_end']
        res[role]=dict(seconds=perf_counter()-t,cold=len(best),sha256=sha256(best).hexdigest(),choices=prices)
        print(case,c,n,role,res[role]['cold'],res[role]['seconds'],flush=True)
    (out/'verified.json').write_text(json.dumps(dict(sparse=json.loads((seed/'prepare-sparse.log').read_bytes()),arms=res,source=m['truthful_source']),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.c,a.n)
