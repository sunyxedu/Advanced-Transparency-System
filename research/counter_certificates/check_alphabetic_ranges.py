"""Exercise independently reusable source ranges, genuine original issuances and cold historical windows."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

import alphabetic_range_service as ranges
import alphabetic_source as source
import check_shared_window_service as controls
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import shared_window_codec as codec


def job(s,binary,image,data,expected,path,assumptions,prove):
    path.mkdir(parents=True,exist_ok=True)
    (path/'input').write_bytes(data)
    (path/'expected').write_bytes(expected)
    env=dict(os.environ,RISC0_DEV_MODE='0')
    with (path/'execute.log').open('w') as log:
        subprocess.run([s.host,'execute',binary,path/'input',path/'executed',*assumptions],stdout=log,stderr=log,env=env,check=True)
    assert (path/'executed').read_bytes()==expected
    if prove and not (path/'receipt').is_file():
        with (path/'prove.log').open('w') as log:
            subprocess.run([s.host,'prove',binary,path/'input',path/'receipt','succinct',*assumptions],stdout=log,stderr=log,env=env,check=True)
    assert verified_journal(s.host,image,path/'receipt')==expected


def run(args):
    s=controls.open128(args.case)
    folder=args.folder
    out=folder/args.case
    out.mkdir(parents=True,exist_ok=True)
    end=len(s.views['ordinary'])-1
    matrices={'split':(0,2,end),'whole':(0,end),'late':(0,1,2,end)}
    if args.action=='range':
        a=source.Publisher(s,first=args.first,stop=args.stop)
        job(s,folder/'alphabetic_source.bin',(folder/'alphabetic_source.id').read_text().strip(),
            *a.range_job(),out/f'{args.first}-{args.stop}',[],True)
        return
    bounds=matrices[args.schedule]
    arcs=list(zip(bounds,bounds[1:]))
    archive=ranges.Publisher([source.Publisher(s,first=a,stop=b) for a,b in arcs])
    range_id=(folder/'alphabetic_source.id').read_text().strip()
    fused_id=(folder/'alphabetic_ranges.id').read_text().strip()
    originals=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in ('ordinary','grouped')]
    data,expected=archive.job(bytes.fromhex(range_id),originals)
    directory=out/args.schedule
    pieces=[out/f'{a}-{b}'/'receipt' for a,b in arcs]
    job(s,folder/'alphabetic_ranges.bin',fused_id,data,expected,directory,[*s.receipts.values(),*pieces],args.action=='fuse')
    receipt=(directory/'receipt').read_bytes()
    golden=controls.load(s.graph,'answers')
    sessions=controls.workloads(s,args.case)
    for j in range(1,end+1):
        lo,hi=s.views['ordinary'][j-1].size,s.views['ordinary'][j].size
        keys=sorted({q[3] for q in s.requests['ordinary']})
        sessions['frame-'+str(j)]=(None,[[j,hi,s.views['ordinary'][j].raw,k,lo,hi,last,None] for k in keys for last in (False,True)])
    result={}
    for name,(ids,extra) in sessions.items():
        qs=([s.requests['ordinary'][i] for i in ids] if ids is not None else
            [[*q[:-1],s.views['ordinary'][q[0]].mapping] for q in extra])
        truth=tuple(controls.wanted(s,qs))
        if ids is not None:
            assert all(sha256(caps.encode(a)).digest()==golden[i] for a,i in zip(truth,ids,strict=True))
        prices={}
        for j,kind in enumerate(('ordinary','grouped')):
            requests=qs if kind=='ordinary' else [[*q[:-1],s.views[kind][q[0]].root] for q in qs]
            context=caps.encode([receipt,source.compact_claim(kind,s.sources[kind],requests),s.signature])
            verified=ranges.bind_source(kind,s.trust,range_id,s.images[kind],originals[j][1],expected,s.signature,s.notes)
            for weighted in (False,True):
                packet,stats=ranges.build(s,archive,kind,requests,weighted=weighted)
                wire,_=codec.encode(packet)
                decoded=codec.decode(wire)
                found,work=ranges.cold(kind,s.trust,fused_id,range_id,s.images[kind],s.host,s.notes,requests,context,decoded)
                assert found==truth and stats['cost']==work['bytes']-work['table_bytes']
                if name=='frame-1' and packet[2]:
                    # Omitted selected releases cannot prove a nonempty full original window.
                    bad=[*packet]
                    bad[2:5]=[[],b'',[]]
                    try:
                        ranges.read(kind,verified,requests,bad)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError('unproved source range accepted')
                prices[kind+('-weighted' if weighted else '-regular')]=dict(queries=len(requests),ranges=len(packet[2]),
                    cold=len(context)+len(wire),context=len(context),wire=len(wire),posting_hashes=work['hashes'])
        result[name]=prices
    report=dict(schedule=bounds,original_records=archive.size,signed_size=s.sources['ordinary'][2],
                range_receipts=sum(p.stat().st_size for p in pieces),fused_receipt=len(receipt),sessions=result)
    (directory/'results.json').write_text(json.dumps(report,sort_keys=True)+'\n')
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('range','fuse','check'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('folder',type=Path)
    p.add_argument('--first',type=int)
    p.add_argument('--stop',type=int)
    p.add_argument('--schedule',choices=('split','whole','late'),default='split')
    run(p.parse_args())
