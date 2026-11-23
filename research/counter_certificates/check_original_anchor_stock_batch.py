"""Run a jointly licensed original-body batch from fresh public client inputs and compare cold alternatives."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import process_time

import external_prefix_caps as caps
from check_ct_certified_service import policy
from check_original_anchor_source import actual,HOST
from check_shared_window_genesis import config
import checkpoint_manifest as cm
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from multihead_anchor_forest import Planner
from multihead_repair_receiver import best_transport,transport
from original_anchor_source import load_sample
from original_anchor_stock_batch import (choose_packet_plan,enumerate_rows,observations,outputs,receive,opened_cells)
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
import shared_manifest_source as carry
from shared_window_genesis import record_tape,records
from detached_graph_read import signed_link

OUT=Path('tmp/original-anchor-batch-2026-11-23')


def tasks(sample,source,cohort):
    requests=[]
    for row in sample.rows:
        n=row.n;key=sample.names[row.key]
        if cohort=='audit':
            cases=((0,n,False),(0,n,True),(max(0,n-16),n,False))
        else:
            cases=((max(0,n-8),n,True),)
        for a,b,last in (*cases,(max(0,n-9),max(0,n-1),True)):
            view=source.views['ordinary'][row.epoch];group=source.views['grouped'][row.epoch]
            requests.append((row.epoch,key,n,row.raw,view.mapping,group.root,b,sample.tree.at(b).root,a,b,last))
    return requests


def raw_replay(case,requests,wire):
    tag,signed,layout,tape=transport(wire)
    require(tag==b'OAreplay','incorrect literal original input')
    dates={}
    for e,_,n,*_ in requests:
        require(dates.setdefault(e,n)==n,'conflicting issuance size')
    ends=[dates[e] for e in range(len(dates))]
    require(ends[0]==0 and all(i<j for i,j in zip(ends,ends[1:])),'nonconsecutive original dates')
    raw=records(tape,layout,ends[-1]);_,trust,_,wasm,runner,notes=config(case)
    manifest=[];labels=[];tree=Directory(TreeHash,True);before=0
    with policy(runner,wasm,trust.policy) as mapper:
        for n in ends[1:]:
            items=mapper(raw[before:n]);labels.extend(items)
            manifest.append(cm.make(trust.policy,before,raw[before:n],items)[0]);before=n
    for v in raw:tree.append_leaf(TreeHash.leaf(v))
    _,bis,_,bgs=carry._histories(trust,manifest)
    signed_link(trust.origin,signed,bis[-1].state,notes)
    answers=[]
    for e,name,n,rr,bi,bg,pin,anchor,lo,hi,last in requests:
        view=bis[e].state
        require((view.size,view.raw,view.mapping,bgs[e].root)==(n,rr,bi,bg) and
                0<=lo<=hi<=pin<=n and tree.at(pin).root==anchor,'incorrect historical origin')
        hits=[p for p in range(lo,hi) if name in labels[p]]
        answers.append(tuple((p,raw[p]) for p in (hits[-1:] if last else hits)))
    return answers


def fresh(case,requests,wire):
    if transport(wire)[0]==b'OAreplay':return raw_replay(case,requests,wire)
    _,trust,_,_,_,notes=config(case)
    return receive(trust,HOST,notes,requests,wire)


def partial(case,n):
    sample=load_sample(case,n);s,_,_,_=actual(case,n)
    dates=[v.size for v in s.views['ordinary']]
    manifests=[cm.make(s.trust.policy,a,s.raw[a:b],s.labels[a:b])[0] for a,b in zip(dates,dates[1:])]
    normalized=carry.encode(manifests)
    projection=carry.verify(s.trust,sample.parent_receipt,s.host,sample.signed,normalized,s.notes)
    area=OUT/(case+str(n))/'one-key';area.mkdir(parents=True,exist_ok=True)
    candidates=[r for r in sample.rows if r.n==n]
    chosen=max(candidates,key=lambda row:len(row.positions));k=int.from_bytes(chosen.key,'big')
    requests=[r for r in tasks(sample,s,'audit') if route(r[1])==k]
    paths=[consistency_path(sample.tree.at(r[2]),r[6]) for r in requests]
    keys,template,known=observations(projection,requests,paths)
    groups=outputs({k:chosen.positions},requests);union=sorted({p for g in groups for p in g})
    ptr=sample.rows.index(chosen);view=projection.binary_views[-1]
    rows=[(chosen.epoch,view,chosen.key,chosen.positions,chosen.spans)]
    planner=Planner(union,known,[chosen.spans])
    plan,available=choose_packet_plan(planner,rows,union,known,use_anchors=True)
    extra=[sample.tree.at(a+w).subroot(a,w) for a,w in plan.words]
    covers=[] if all(v in available for v in chosen.spans) else [chosen.cover]
    body=[[sample.raw[p] for p in union],plan.lists,plan.ragged,extra,covers,
          [[ptr,chosen.epoch,chosen.key,sample.paths[ptr]]]]
    obj=['projected-partial',sample.receipt.read_bytes(),sample.signed,normalized,
         [chosen.positions] if template[k] is None else [],paths,body]
    wire,codec=best_transport(obj);(area/'projected-partial.cold').write_bytes(wire)
    (area/'requests').write_bytes(caps.encode(requests))
    truth=[tuple((p,sample.raw[p]) for p in g) for g in groups]
    assert fresh(case,requests,wire)==truth
    def reject(fn):
        try:fn()
        except (RuntimeError,ValueError):return
        raise AssertionError('accepted an altered stock batch')
    bad=[list(r) for r in requests];bad[-1][5]=bytes(32)
    reject(lambda:fresh(case,bad,wire))
    broken=caps.decode(caps.encode(obj));broken[-1][0][-1]+=b'!'
    reject(lambda:fresh(case,requests,best_transport(broken)[0]))
    broken=caps.decode(caps.encode(obj));broken[-1][-1][0][0]=0
    reject(lambda:fresh(case,requests,best_transport(broken)[0]))
    result=dict(cold=len(wire),codec=codec,answer=sha256(caps.encode(truth)).hexdigest(),
                queries=len(requests),positions=len(union),row_openings=1,wire_sha256=sha256(wire).hexdigest())
    (area/'verified.json').write_text(json.dumps(result,indent=2)+'\n');print(case,'one key',result)


def make(case,n,*,native=False):
    sample=load_sample(case,n);s,_,parent,_=actual(case,n)
    source_tree=sample.tree;ends=[v.size for v in s.views['ordinary']]
    manifests=[]
    for a,b in zip(ends,ends[1:]):
        manifests.append(cm.make(s.trust.policy,a,s.raw[a:b],s.labels[a:b])[0])
    normalized=carry.encode(manifests)
    projection=carry.verify(s.trust,parent,s.host,sample.signed,normalized,s.notes)
    for cohort in ('sparse','audit'):
        area=OUT/(case+str(n))/cohort;area.mkdir(parents=True,exist_ok=True)
        requests=tasks(sample,s,cohort)
        (area/'requests').write_bytes(caps.encode(requests))
        paths=[consistency_path(source_tree.at(row[2]),row[6]) for row in requests]
        keys,template,known=observations(projection,requests,paths)
        positions={k:[i for i,labels in enumerate(s.labels[:n]) if sample.names[k.to_bytes(32,'big')] in labels]
                   for k in keys}
        overrides=[positions[k] for k in keys if template[k] is None]
        assert all(template[k] is None or template[k]==positions[k] for k in keys)
        grouped=outputs(positions,requests);union=sorted({i for g in grouped for i in g})
        bodies=[sample.raw[p] for p in union]
        expected=[tuple((i,sample.raw[i]) for i in g) for g in grouped]
        gold=sha256(caps.encode(expected)).hexdigest()
        results={}
        def store(name,obj,stats):
            wire,codec=best_transport(obj)
            (area/(name+'.cold')).write_bytes(wire)
            start=process_time();answers=fresh(case,requests,wire)
            require(sha256(caps.encode(answers)).hexdigest()==gold,'unexpected cold answers')
            results[name]=dict(cold=len(wire),codec=codec,wire_sha256=sha256(wire).hexdigest(),
                               answer=gold,query_count=len(requests),unique_originals=len(union),
                               parent_process_cpu=process_time()-start,**stats)
            print(case,cohort,name,len(wire),stats,flush=True)
        for arm in (('source-native',) if native else ('source-raw','projected-raw','projected')):
            if arm=='source-native':
                from carry_group_payload import from_material,prove
                extra,account=prove(projection.by_key,keys,from_material(s),union,raw_cells=opened_cells(projection,known))
                store(arm,[arm,parent.read_bytes(),sample.signed,normalized,overrides,paths,[bodies,extra]],dict(
                    native_payload_bytes=len(extra),native_statistics=account))
                continue
            child=arm.startswith('projected')
            mode='projected' if child else 'source-raw'
            rows=enumerate_rows(keys,positions,projection.binary_views) if child else []
            if child:assert [r[-1] for r in rows]==[r.spans for r in sample.rows]
            planner=Planner(union,known,[r[-1] for r in rows])
            plan,available=choose_packet_plan(planner,rows,union,known,use_anchors=arm=='projected')
            def value(i,m):return source_tree.at(i+m).subroot(i,m)
            extra=[value(*v) for v in plan.words]
            covers=[r.cover for r in (sample.rows if child else ()) if not all(v in available for v in r.spans)]
            body=[bodies,plan.lists,plan.ragged,extra,covers]
            store(arm,[mode,(sample.receipt if child else parent).read_bytes(),sample.signed,normalized,overrides,
                       paths,body],dict(opaque_raw_words=len(extra),opaque_cover_words=len(covers),
                                        selected_lists=len(plan.lists),raw_joins=len(plan.joins)))
        cache=area/'result.json';previous=json.loads(cache.read_text()) if cache.exists() else {}
        if not native:
            choices=[]
            for fmt in range(3):
                obj=[b'OAreplay',sample.signed,fmt,record_tape(sample.raw,fmt)]
                wire,codec=best_transport(obj);choices.append((len(wire),fmt,obj))
            _,_,obj=min(choices,key=lambda c:c[:2]);store('raw-replay',obj,{'framing':obj[2]})
        previous.update(results);cache.write_text(json.dumps(previous,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'))
    p.add_argument('n',type=int);p.add_argument('--native',action='store_true')
    p.add_argument('--read',type=Path);p.add_argument('--requests',type=Path);p.add_argument('--partial',action='store_true')
    a=p.parse_args()
    if a.read:
        print(sha256(caps.encode(fresh(a.case,caps.decode(a.requests.read_bytes()),a.read.read_bytes()))).hexdigest())
    elif a.partial:partial(a.case,a.n)
    else:make(a.case,a.n,native=a.native)
