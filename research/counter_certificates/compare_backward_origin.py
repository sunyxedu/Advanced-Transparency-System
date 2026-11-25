"""Enroll old comparison roots by replaying the approved stateful WASM and checking the original operator signature."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from time import process_time,perf_counter

import backward_radix_service as radix
from check_causal_native_archive import authority
from check_ct_certified_service import policy as mapper
from check_shared_window_genesis import config
from compare_backward_joint import Data
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from grouped_incidence_avl import GENESIS as AVL0
from grouped_incidence_neighbors import epoch as avl_step
from incidence_directory import Publisher
from live_vindex_release import LiveVIndex
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency
from vindex_cold_windows import authenticate_raw
from vindex_external_audit import VALUE


def configuration(case,dates):
    alias='go' if case.startswith('go') else case
    _,trust,_,wasm,driver,note=config('go' if alias=='go' else 'sabre')
    return [alias,str(wasm.resolve()),trust.policy,str(driver.resolve()),str(note.resolve()),sha256(encode(dates)).digest()]


def auth_packet(case,dates,raw,rows,end):
    paid=dates[end-1]
    signature=authority(case,dates)[0]
    material=[dates[:end],paid,rows[:paid],raw.at(dates[-1]).root,signature,list(consistency_path(raw.at(dates[-1]),paid))]
    if paid<dates[-1]:material.append(dates[-1])
    return material


def check_input(cfg,source):
    origin,wasm,approved,driver,note,dates_hash=cfg
    dates,n,rows,terminal,sig,bridge,*anchor=source
    end=anchor[0] if anchor else n
    require(len(anchor)<=1 and n<=end and sha256(encode(dates)).digest()==dates_hash and len(rows)==n and dates[-1]==n and
            all(a<b for a,b in zip([0,*dates],dates)), 'wrong original history calendar')
    require(sha256(Path(wasm).read_bytes()).digest()==approved,'unregistered raw program')
    start=perf_counter()
    native=Directory(TreeHash,True)
    for r in rows:
        require(type(r) is bytes,'invalid original raw row');native.append_leaf(TreeHash.leaf(r))
    verify_consistency(n,end,native.root(),terminal,tuple(bridge))
    signed=authenticate_raw(origin,end,terminal,sig,note)
    checked=[]
    with mapper(driver,wasm,approved) as project:
        for a in range(0,n,128):
            checked.extend(project(rows[a:a+128]))
    require(len(checked)==n,'lost mapper continuations')
    return native,checked,signed,perf_counter()-start


def structures(dates,rows,labels,raw,*,full):
    archive=radix.Archive(1,capture=True);bank=Publisher('frequency');stock=LiveVIndex()
    avl,tree=AVL0,None;avls=[];banks=[]
    positions=defaultdict(list);scope=[]
    times=dict(radix=0,frequency=0,avl=0,vindex=0);start=0
    for epoch,end in enumerate(dates,1):
        groups=defaultdict(list)
        for p in range(start,end):
            h=raw.layers[0][p] if labels[p] else None
            for name in sorted(set(labels[p])):
                groups[name].append((p,h));positions[name].append(p)
        pos={k:[i for i,_ in values] for k,values in groups.items()};ordered=sorted(groups.items())
        begin=process_time();r=archive.publish(end,pos);times['radix']+=process_time()-begin
        begin=process_time();snap,_,_=bank.append(ordered);banks.append(snap);times['frequency']+=process_time()-begin
        begin=process_time();avl,tree,_,_=avl_step(avl,ordered,old=tree,stage=epoch);avls.append((avl,tree));times['avl']+=process_time()-begin
        begin=process_time()
        changes={}
        for k in groups:
            s=archive.ids[k];t=archive.postings[s];changes[k]=VALUE.pack(0,0,t.count,t.root())
        stockmap=stock.publish(changes);times['vindex']+=process_time()-begin
        scope.append([end,raw.at(end).root,r.seq,r.root,None,stockmap,snap.pin.fields(),avl.fields()])
        start=end
    begin=process_time();data=Data(archive,materialized=full);times['address_feed_and_optional_literal_cells']=process_time()-begin
    for record in scope:record[4]=data.feed.at(record[2]).root
    return SimpleNamespace(radix=archive,data=data,banks=banks,bank=bank,avls=avls,positions=positions,scope=scope,times=times)


def answer_hash(answers):
    return sha256(encode([[[p,TreeHash.leaf(body)] for p,body in found] for found in answers])).hexdigest()


def cold_main():
    import json
    import os
    import resource
    import sys
    from compare_backward_workload import decompress
    mode,cfg_path,source_path,schedule_path,result=sys.argv[1:]
    cfg=decode(Path(cfg_path).read_bytes())
    source=decompress(Path(source_path).read_bytes())
    chosen,n,rows,_,_,_=source;dates=chosen[:chosen.index(n)+1]
    raw,labels,signed,elapsed=check_input(cfg,source)
    qs=decode(Path(schedule_path).read_bytes())
    oracle=defaultdict(list)
    for p,ks in enumerate(labels):
        for k in set(ks):oracle[k].append(p)
    from bisect import bisect_left
    gold={}
    for label,e,cut,root,questions in qs:
        if cut>n:continue
        require(raw.at(cut).root==root and dates[e-1]==cut,'caller requested a different actual old raw cutoff')
        answers=[]
        for k,a,b,last in questions:
            ps=oracle.get(k,[]);poss=ps[bisect_left(ps,a):bisect_left(ps,b)]
            if last:poss=poss[-1:]
            answers.append([(p,rows[p]) for p in poss])
        gold[f'{e}-{label}']=answer_hash(answers)
    report={'root':raw.root().hex(),'signed_size':signed,'policy_sha256':cfg[2].hex(),'checked_raw_prefix':n,'source_decode_signature_and_wasm_wall_s':elapsed,
            'distinct_names':len(oracle),'verified_occurrences':sum(map(len,oracle.values())), 'direct_original_answer_sha256s':gold,'affinity':sorted(os.sched_getaffinity(0))}
    if mode=='compile':
        start=perf_counter();ctx=structures(dates,rows,labels,raw,full=False)
        Path(result).with_suffix('.scopes').write_bytes(encode(ctx.scope))
        report.update(index_compile_wall_s=perf_counter()-start,index_compile_cpu_s=ctx.times,
                      program_verified_release_count=len(ctx.scope),issue_scope_sha256=sha256(encode(ctx.scope)).hexdigest())
    else:require(mode=='direct','wrong raw source role')
    report['peak_process_rss_kib']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    Path(result).write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':cold_main()
