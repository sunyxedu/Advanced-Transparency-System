"""Verify the catalogue of weighted layouts through original signed key histories at a cold reader."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

import alphabetic_source as source
import check_shared_window_service as controls
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import shared_window_codec as codec


def check(s,case,folder,action,prune=False):
    home=folder/case
    home.mkdir(parents=True,exist_ok=True)
    pub=source.Publisher(s,minimize_menu=prune)
    kinds=("ordinary","grouped")
    certified=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in kinds]
    data,expected=pub.job(certified,menu=True)
    (home/'input').write_bytes(data)
    (home/'expected').write_bytes(expected)
    image=(folder/'alphabetic_source.id').read_text().strip()
    env=dict(os.environ,RISC0_DEV_MODE="0")
    def run(mode,output,*extra):
        cmd=[s.host,mode,folder/'alphabetic_source.bin',home/'input',home/output,*extra,*(s.receipts[k] for k in kinds)]
        with (home/(mode+'.log')).open('w') as log:
            subprocess.run(cmd,stdout=log,stderr=log,check=True,env=env)
    run('execute','executed')
    assert expected==(home/'executed').read_bytes()
    if action=='prove':
        run('prove','receipt','succinct')
    if action!='execute':
        assert verified_journal(s.host,image,home/'receipt')==expected
    report=dict(actual_signed_size=s.sources["ordinary"][2],prefix=pub.size,unique_roots=len(pub.menu.ids),
                thresholds=len(pub.menu.tiers),distinct_menu_joins=len(pub.menu.joins),
                separate_joins=(len(pub.keys)-1)*len(pub.menu.ids),witness_bytes=len(pub.menu.witness()),workloads={})
    report["cover"]=pub.menu.cover_stats
    gold=controls.load(s.graph,'answers')
    for name,(ids,other) in controls.workloads(s,case).items():
        q=([s.requests['ordinary'][i] for i in ids] if ids is not None else
           [[*r[:-1],s.views['ordinary'][r[0]].mapping] for r in other])
        truth=tuple(controls.wanted(s,q))
        if ids is not None:
            assert all(sha256(caps.encode(a)).digest()==gold[i] for a,i in zip(truth,ids,strict=True))
        metrics={}
        for j,k in enumerate(kinds):
            qs=q if k=='ordinary' else [[*r[:-1],s.views[k][r[0]].root] for r in q]
            checked=source.join_claims(k,s.trust,s.images[k],certified[j][1],expected,s.signature,s.notes)
            base,_=source.build(s,pub,k,qs)
            wanted={route(r[3]) for r in qs}
            options={'balanced':base,'weighted':[b'ASquery2',base[1],pub.opening(wanted,weighted=True),base[3]]}
            for i in range(len(pub.menu.ids)):
                edge=[pub.menu.opening(i),pub.opening(wanted,layout_index=i)]
                options[str(i)]=[b'ASquery3',base[1],edge,base[3]]
            wires={}
            for label,packet in options.items():
                w,_=codec.encode(packet)
                assert source.read(k,checked,qs,codec.decode(w))[0]==truth
                wires[label]=w
            selected=min((l for l in wires if l.isdecimal()),key=lambda l:len(wires[l]))
            metrics[k]=dict(warm={l:len(w) for l,w in wires.items()},selected=int(selected))
            if action!='execute':
                context=caps.encode([(home/'receipt').read_bytes(),source.compact_claim(k,s.sources[k],qs),s.signature])
                packet=codec.decode(wires[selected])
                assert source.cold(k,s.trust,image,s.images[k],s.host,s.notes,qs,context,packet)[0]==truth
                metrics[k].update(context=len(context),cold=len(context)+len(wires[selected]))
                if name=='one':
                    wrong=[*packet]
                    wrong[2]=[[len(pub.menu.ids),[]],packet[2][1]]
                    try:
                        source.read(k,checked,qs,wrong)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("unissued weighted layout")
            (home/(name+'-'+k+'.wire')).write_bytes(wires[selected])
        report['workloads'][name]=metrics
    (home/(action+'.json')).write_text(json.dumps(report,sort_keys=True)+'\n')
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prove','execute','check'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('folder',type=Path)
    p.add_argument('--prune',action='store_true')
    a=p.parse_args()
    check(controls.open128(a.case),a.case,a.folder,a.action,a.prune)
