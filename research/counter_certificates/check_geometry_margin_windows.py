"""Measure detached signed geometry-only historical reads against the earlier genuine DY/BH/BN and raw baselines."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_dual_issuer_selective import data,fresh_names
from check_online_slot_dictionary import infrastructure
from check_original_anchor_stock_batch import tasks
from dual_issuer_views import AREA as DUAL,build_job
import external_prefix_caps as caps
import geometry_margin_source as geo
import geometry_margin_windows as service
from multihead_repair_receiver import best_transport,transport
from original_anchor_source import load_sample
from packed_digit_runs import require


def fresh(case,req,wire):
    tag,physical,signed,packet=transport(wire);require(tag==b'GKread01','different geometry service')
    _,trust,bi,host,notes=infrastructure(case,'ordinary',Path('tmp'));images={'ordinary':bi,'grouped':infrastructure(case,'grouped',Path('tmp'))[2]}
    with TemporaryDirectory() as tmp:
        receipt=Path(tmp)/'receipt';receipt.write_bytes(physical);s=geo.authorise(trust,images,host,receipt,signed,notes)
    return service.read(s,req,packet)


def run(case,n):
    s=data(case,n);sample=geo.cold_sample(case,n);original=load_sample(case,n);_,_,viewtree,_=build_job(s)
    base=sample.folder/'windows';base.mkdir(exist_ok=True);prior=json.loads((DUAL/(case+str(n)+'-windows')/'verified.json').read_text());out={}
    for cohort in ('audit','sparse','unseen','interior'):
        q=fresh_names(s,original) if cohort in ('unseen','interior') else tasks(original,s,cohort)
        if cohort=='interior':q=[x for x in q if x[0] in (1,(len(s.views['ordinary'])-1)//2)]
        fields,stats=service.make(sample.archive,s,q,viewtree)
        warm,wcodec=best_transport(fields);packet,codec=best_transport([b'GKread01',sample.receipt.read_bytes(),sample.signed,fields])
        path=base/(cohort+'.cold');path.write_bytes(packet);ans=fresh(case,q,path.read_bytes());check=sha256(caps.encode(ans)).hexdigest()
        old=prior[cohort];require(all(check==v['original_answer_sha256'] for v in old['arms'].values()),'other authenticated original outputs')
        out[cohort]=dict(**stats,cold=len(packet),warm=len(warm),warm_codec=wcodec,codec=codec,answer=check,best_genuine_native={
            k:min(v['bytes'] for name,v in old['arms'].items() if name.startswith(k+'-')) for k in ('DY','BH','BN')},
            other=old['original_controls'])
        print(case,cohort,len(packet),len(warm),stats['directory_bytes'],stats['raw_words'],flush=True)
    (base/'verified.json').write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
