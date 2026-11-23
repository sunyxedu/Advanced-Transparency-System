"""Verify native hash-only payload material under a single genuine CPCARRY source with all held BI, BG2 and raw endpoints."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import external_prefix_caps as caps
from carry_group_payload import bridge_cells,from_material,manifest_cells,preview_positions,prove,read
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from measure_run_source_controls import source_manifest
from original_anchor_source import load_sample
from original_extension_indexes import build_case
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from shared_manifest_source import verify,encode


OUT=Path('tmp/carry-group-payload-2026-11-23')


def questions(sample,source,cohort):
    rows=[]
    for cell in sample.rows:
        n=cell.n;cut=cell.epoch;key=sample.names[cell.key]
        earlier=max(0,n-1)
        windows=[(0,n,False),(0,n,True),(max(0,n-16),n,False)] if cohort=='audit' else [(max(0,n-8),n,True)]
        windows.append((max(0,n-9),earlier,True))
        for l,h,last in windows:
            rows.append((cut,key,n,cell.raw,source.views['ordinary'][cut].mapping,source.views['grouped'][cut].root,
                         h,sample.tree.at(h).root,l,h,last))
    return rows


def check_case(case,n):
    s=build_case(case,n);selected=load_sample(case,n);manifest=source_manifest(s);folder=OUT/(case+str(n))
    folder.mkdir(parents=True,exist_ok=True);packet=encode(manifest)
    proj=verify(s.trust,selected.parent_receipt,s.host,s.signature,packet,s.notes)
    require(list(proj.binary_views)==s.views['ordinary'] and list(proj.grouped_views)==s.views['grouped'],
            'different original BI/BG2 issuances');material=from_material(s);keys=list(selected.names)
    expected={int.from_bytes(h,'big'):tuple(p for p,v in enumerate(s.labels) if k in v) for h,k in selected.names.items()}
    output={}
    for cohort in ('audit','sparse'):
        req=questions(selected,s,cohort);want=[];U=set();bridges={}
        for e,k,n0,raw,bi,bg,pin,raw_pin,lo,hi,last in req:
            x=proj.binary_views[e];y=proj.grouped_views[e]
            require((n0,raw,bi,bg)==(x.size,x.raw,x.mapping,y.root),'invalid native historical request')
            proof=consistency_path(s.tree.at(n0),pin);verify_consistency(pin,n0,raw_pin,raw,proof)
            if pin!=n0:bridges[pin,n0]=(pin,raw_pin,n0,proof)
            all_hits=[p for p in expected[route(k)] if lo<=p<hi];ans=all_hits[-1:] if last else all_hits
            U.update(ans);want.append(tuple((p,s.raw[p]) for p in ans))
        digests={p:TreeHash.leaf(s.raw[p]) for p in U}
        for mode,cells in (('native',()),('hybrid',manifest_cells(proj)),('bridged',bridge_cells(proj,bridges.values()))):
            wire,stat=prove(proj.by_key,keys,material,U,raw_cells=cells)
            truth,other=read(proj.by_key,keys,U,digests,wire,raw_cells=cells)
            require(other==stat and truth==expected and preview_positions(proj.by_key,keys,wire)==(truth,stat['metadata_bytes']),'source native payload verification failed')
            answers=[]
            for e,k,n0,raw,bi,bg,pin,raw_pin,lo,hi,last in req:
                present=[p for p in truth[route(k)] if lo<=p<hi];ans=present[-1:] if last else present
                answers.append(tuple((p,s.raw[p]) for p in ans))
            require(answers==want,'different genuine older request output')
            if U:
                p=min(U);bad={**digests,p:bytes(32)}
                try:read(proj.by_key,keys,U,bad,wire,raw_cells=cells)
                except ValueError:pass
                else:raise AssertionError('a false body passed native repair')
            if wire:
                changed=bytes([wire[0]^1])+wire[1:]
                try:read(proj.by_key,keys,U,digests,changed,raw_cells=cells)
                except ValueError:pass
                else:raise AssertionError('an altered native proof passed')
            label=cohort+'-'+mode;out=dict(**stat,requests=len(req),union=len(U),bytes=len(wire),
                already_paid_bridge_path_words=sum(len(v[3]) for v in bridges.values()) if mode=='bridged' else 0,
                already_paid_bridge_distinct_words=len({h for v in bridges.values() for h in v[3]}) if mode=='bridged' else 0,
                answers=sha256(caps.encode(answers)).hexdigest(),parent_bytes=selected.parent_receipt.stat().st_size)
            (folder/(label+'.proof')).write_bytes(wire);output[label]=out;print(case,label,out,flush=True)
    (folder/'checked.json').write_text(json.dumps(output,indent=2)+'\n')


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case');a.add_argument('n',type=int)
    o=a.parse_args();check_case(o.case,o.n)
