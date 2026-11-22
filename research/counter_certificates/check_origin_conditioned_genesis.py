"""Charge the same verified raw terminal to complete original replay, and match all record tape layouts for omissions."""

import argparse
from hashlib import sha256
import json
from check_licensed_record_projection import ROOT,isolated
from check_shared_native_histories import ROOT as OLD
import external_prefix_caps as caps
import licensed_projection_receiver as rx
from original_extension_indexes import build_case
import shared_window_genesis as genesis
import shared_window_codec as codec


def run(case,n,kind):
    home=ROOT/(case+str(n))/kind;s=build_case(case,n);dates=[v.size if kind=='ordinary' else v.cut.size for v in s.views[kind][1:]]
    checked=json.loads((home/'checked.json').read_bytes());cache=home/'trusted-housekeeping';report={}
    for name,v in checked.items():
        folder=home/name;req=folder/'request';gold=(OLD/(case+str(n))/'mixed-ordinary'/(name+'-answers')).read_bytes();res={}
        matched=[('raw-installed',[b'LPrawold',kind,b'',b'',[dates,2,b'']],list(s.raw))]
        for group in ['project/'+kind+'-installed','project/'+kind+'-fresh','project/carry-fresh']:
            proof=v['winners'][group].replace('/','-')
            obj=rx.decode((folder/(proof+'.sw')).read_bytes());p=obj[4]
            from licensed_record_projection import read_positions
            records=genesis.records(p[5],p[4],len(read_positions(n,p[3])))
            matched.append((group.replace('/','-'),obj,records))
        for arm,message,bodies in matched:
            costs={}
            for lay in range(3):
                if arm=='raw-installed':
                    message[4][1]=lay;message[4][2]=genesis.record_tape(bodies,lay)
                else:
                    message[4][4]=lay;message[4][5]=genesis.record_tape(bodies,lay)
                sw,br=rx.formats(message)
                for enc,raw in [('sw',sw),('br',br)]:
                    path=folder/(arm+'-layout'+str(lay)+'.'+enc);path.write_bytes(raw)
                    costs[lay,enc]=(len(raw),path)
            (lay,enc),(best,file)=min(costs.items(),key=lambda kv:kv[1][0])
            answers=isolated('read',case,kind,file,request=req,retained=cache if 'installed' in arm else None)
            assert answers.returncode==0,(arm,answers.stderr[-800:]);assert answers.stdout==gold
            res[arm]=dict(size=best,layout=lay,encoding=enc,original_bodies=len(bodies),result_sha256=sha256(gold).hexdigest(),
                          competition={str(l)+'-'+e:cs[0] for (l,e),cs in costs.items()})
        report[name]=res
        (home/'matched-genesis.json').write_text(json.dumps(report,indent=2)+'\n')
        print(case,kind,name,{k:v['size']for k,v in res.items()},flush=True)


if __name__=='__main__':
    c=argparse.ArgumentParser(description=__doc__);c.add_argument('case');c.add_argument('n',type=int);c.add_argument('--kind',default='ordinary')
    v=c.parse_args();run(v.case,v.n,v.kind)
