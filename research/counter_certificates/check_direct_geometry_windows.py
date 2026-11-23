"""Hold every authentic GK window opening byte fixed and replace only its source authority with genuine direct GD."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_online_slot_dictionary import infrastructure
from dual_issuer_views import AREA as DUAL
import external_prefix_caps as caps
import direct_geometry_source as direct
import geometry_margin_source as old
from geometry_margin_windows import read
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require


def detached(case,requests,packet):
    tag,seal,signed,payload=transport(packet);require(tag==b'GDread01','unrecognized direct source window')
    _,trust,bi,host,notes=infrastructure(case,'ordinary',Path('tmp'));imgs=dict(ordinary=bi,grouped=infrastructure(case,'grouped',Path('tmp'))[2])
    with TemporaryDirectory() as folder:
        p=Path(folder)/'proof';p.write_bytes(seal);source=direct.authorise(trust,imgs,host,p,signed,notes)
    return read(source,requests,payload)


def check(case,n):
    key=case+str(n);src=direct.cold_sample(case,n);prior=old.AREA/key/'windows'
    result=json.loads((prior/'verified.json').read_text());outdir=src.folder/'windows';outdir.mkdir(exist_ok=True);out={}
    for cohort,record in result.items():
        requests=caps.decode((DUAL/(key+'-windows')/(cohort+'.requests')).read_bytes())
        tag,oldseal,signed,body=transport((prior/(cohort+'.cold')).read_bytes())
        require(tag==b'GKread01' and signed==src.signed,'incompatible old published state')
        packet,codec=best_transport([b'GDread01',src.receipt.read_bytes(),signed,body]);path=outdir/(cohort+'.cold');path.write_bytes(packet)
        answers=detached(case,requests,path.read_bytes());digest=sha256(caps.encode(answers)).hexdigest()
        require(digest==record['answer'],'different genuine raw outputs or historical semantics')
        out[cohort]=dict(cold=len(packet),codec=codec,common_warm=record['warm'],old_cold=record['cold'],answer=digest,
            complete_payload_identical=True,comparison=record['best_genuine_native'],raw_comparator=record.get('other',{}))
        print(case,cohort,record['cold'],len(packet),record['warm'],flush=True)
    (outdir/'verified.json').write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();check(a.case,a.n)
