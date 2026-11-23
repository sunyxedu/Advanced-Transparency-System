"""Withhold a genuine nonempty group or invent one for an absent route; compare against the unchanged real directory path."""

import argparse
import json
from pathlib import Path

import external_prefix_caps as caps
from check_dual_issuer_selective import data,receiver
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from dual_issuer_selective import native_heads,outputs,raw_pins,shape_data
from dual_issuer_views import AREA
from multihead_repair_receiver import best_transport,transport
from native_incidence_windows import _groups
from packed_digit_runs import require


def check(case,n):
    folder=AREA/(case+str(n)+'-windows');s=data(case,n)
    req=caps.decode((folder/'audit.requests').read_bytes());wire=(folder/'audit-DY-groups.cold').read_bytes()
    tag,fam,kind,cert,signed,views,body=transport(wire);bridges,path,_,_,_=body;keys=sorted({q[1] for q in req})
    all_groups={k:tuple(_groups(s,'grouped',route(k),n)) for k in keys};real=max(all_groups,key=lambda k:len(all_groups[k]))
    absent=next(k for k,g in all_groups.items() if not g);known,_=raw_pins(req,bridges);rejected=[]
    def alternative(groups):
        geometry,proposed,by=shape_data(groups,keys,n);_,wanted=outputs(req,by)
        raw=[s.raw[p] for p in wanted];leaves={a:v for (a,w),v in known.items() if w==1};missing=set(wanted)-leaves.keys()
        for p,v in zip(wanted,raw):leaves[p]=TreeHash.leaf(v)
        proof,items,_=native_heads(proposed,leaves,missing)
        return [bridges,path,geometry,raw,proof]
    def fail(name,material):
        forged,_=best_transport([tag,fam,kind,cert,signed,views,material])
        try:receiver(case,n,req,forged)
        except ValueError:rejected.append(name);return
        raise AssertionError('accepted '+name)
    altered=all_groups.copy();altered[real]=altered[real][1:]
    fail('missing-true-route-group',alternative(altered))
    altered=all_groups.copy();altered[absent]=(all_groups[real][0],)
    fail('manufactured-absent-route-group',alternative(altered))
    if body[3]:
        corrupt=list(body[3]);corrupt[0]=corrupt[0]+b'x'
        fail('changed-returned-original-body',[*body[:3],corrupt,body[4]])
    (folder/'rejections.json').write_text(json.dumps(rejected)+'\n');print(case,rejected,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    o=p.parse_args();check(o.case,o.n)
