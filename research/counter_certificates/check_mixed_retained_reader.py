"""A deliberately strong warm control retains its whole prior raw archive, directory and persistent original WASM instance."""

import argparse
import json
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace

import binary_historical_control as ordinary
from check_ct_certified_service import policy
from check_derived_source_cut import pack,unpack
from check_shared_window_service import wanted
from check_signed_projection import load
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import fork_checkpoint as carry
import group_boundary_log
from hashlib import sha256
from original_extension_indexes import build_case
from rank_page_cover import Directory
import shared_window_genesis as genesis
import shared_window_genesis_head as signed


def wire(s,lo,hi):
    link=signed.prove(s.trust.origin,s.signature,s.tree,hi,s.notes)
    return min((pack([b'MXretain',lo,hi,link,i,genesis.record_tape(s.raw[lo:hi],i)]) for i in range(3)),key=len)


def run(case,end,root,out):
    s=build_case(case,end,root=root);ends=[v.size for v in s.views['ordinary'][1:]];c=ends[-2]
    start_packet=wire(s,0,c);next_packet=wire(s,c,end)
    data=[];labels=[];tree=Directory(TreeHash,True);rules=s.trust.rules();bi=ordinary.Archive(rules,s.trust,tree,data)
    bg=group_boundary_log.Archive(rules,tree,data,joint_births=True);chain=carry.EMPTY_CHAIN;epoch=0;phases=[]
    with policy(s.reader,s.wasm,s.trust.policy) as live:
        for payload,calendar in [(start_packet,ends[:-1]),(next_packet,ends[-1:])]:
            before=perf_counter();tag,lo,hi,link,encoding,body=unpack(payload)
            assert tag==b'MXretain' and lo==len(data) and hi==calendar[-1]
            new=genesis.records(body,encoding,hi-lo);offset=0
            for n in calendar:
                rows=new[offset:n-lo];base=len(data);data.extend(rows)
                for raw in rows:tree.append_leaf(TreeHash.leaf(raw))
                names=live(rows);labels.extend(names);known,_=manifest.make(s.trust.policy,base,rows,names)
                after=carry.append(chain,known.statement());f=SimpleNamespace(before=chain,after=after,journal=known.statement())
                bi.append(f,rows,names);bg.append(f,names);chain=after;epoch+=1;offset+=len(rows)
                assert bi.states[-1]==s.ordinary.states[epoch] and bg.states[-1]==s.grouped.states[epoch]
            official,_,_=signed.read(s.trust.origin,tree.at(hi),link,s.notes);assert official==s.sources['ordinary'][2]
            phases.append(dict(first=lo,end=hi,confirmed_raw_bytes=sum(map(len,new)),record_count=len(new),
                               self_contained_phase_bytes=len(payload),seconds=perf_counter()-before))
    golden=load(s.graph,'answers');results={}
    for kind,views in [('ordinary',[x.state.mapping for x in bi.states]),('grouped',[x.root for x in bg.states])]:
        qs=s.requests[kind]
        for e,n,raw,_,a,b,_,aux in qs:
            assert views[e]==aux and tree.at(n).root==raw and 0<=a<=b<=n<=([0]+ends)[e]
        answers=wanted(SimpleNamespace(raw=data,labels=labels),qs);assert all(sha256(caps.encode(x)).digest()==g for x,g in zip(answers,golden,strict=True))
        results[kind]=dict(questions=len(qs),returned_positions=sum(map(len,answers)))
    dest=out/(case+str(end));dest.mkdir(exist_ok=True,parents=True);(dest/'retained-prefix.wire').write_bytes(start_packet);(dest/'retained-suffix.wire').write_bytes(next_packet)
    return dict(case=case,end=end,earlier=c,retained_prior_raw_bytes=sum(map(len,s.raw[:c])),
                retained_prior_postings=sum(len(set(row)) for row in s.labels[:c]),
                also_retained='live approved WASM instance, native BI and BG2 archives, all raw roots and historical directory states',
                actual_signed_size=official,cumulative=carry.source_journal(s.trust.policy,end,epoch,chain).hex(),phases=phases,answers=results)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--out',type=Path,default=Path('tmp/mixed-source-covers-2026-11-22'));a=p.parse_args()
    print(json.dumps(run(a.case,a.end,a.root,a.out),sort_keys=True))
