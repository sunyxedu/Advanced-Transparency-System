"""Validate original old-root batch proofs without access to the complete directory version file."""

import argparse
from itertools import combinations
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from balance_radix import Head
import bulk_patricia_source as disk
from check_bulk_patricia_source import ROOT
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from historical_hot_directory import Cache,FullHistory,verify_windows
from packed_digit_runs import require
import single_posting_merkle as pat


def assure(cache,source,restricted,epoch,batch,known):
    state,_=source.state(epoch);queries=[]
    for i,k in enumerate(batch):
        pin=max(0,state.size-i%4);hi=pin;lo=max(0,hi-5-i)
        root=disk.RawCut(source,pin).subroot(0,pin) if pin else TreeHash.empty
        queries.append((pin,root,k,lo,hi,i%2==1))
    evidence,fresh=cache.window_proof(epoch,state.size,queries,restricted)
    matches=verify_windows(state,queries,evidence)
    for req,answer in zip(queries,matches,strict=True):
        pin,h,k,lo,hi,latest=req
        ref=disk.verify(state,pin,h,k,lo,hi,latest,source.evidence(epoch,pin,k,lo,hi,latest))
        require(answer==ref,'wrong historical cache window under original native root')
        if known is not None:
            actual=tuple((p,known[p][0]) for p in range(lo,hi) if k in known[p][1]);require(answer==(actual[-1:] if latest else actual),'different raw-derived result')
    return fresh


def subset_files(root,tmp):
    target=Path(tmp)/'posting-only';target.mkdir()
    for name in ('postings','raw','offsets','raw-merkle'):(target/name).symlink_to((root/name).resolve())
    return disk.Reader(target)


def groups(labels):return lambda batch:[labels[int(v)] for v in batch]


def hot_family():
    names=[f'actual-historical-{i}'.encode() for i in range(32)];directory=pat.Directory()
    for name in names:directory.put(route(name),Head(1,1,bytes(32)))
    hot=max(names,key=lambda k:len(directory.open(route(k)).siblings));h=len(directory.open(route(hot)).siblings);epochs=12
    raw=[str(i).encode() for i in range(len(names)+epochs)];labels=[[name] for name in names]+[[hot] for _ in range(epochs)]
    results={};tested=0
    with TemporaryDirectory() as tmp:
        root=Path(tmp)/'data';disk.build(root,raw,[len(names)+j for j in range(epochs+1)],groups(labels),sort_records=9,merge_fanin=3)
        full=FullHistory(root)
        with disk.Reader(root) as A,subset_files(root,tmp) as B:
            for limit in range(h+2):
                cache=Cache(full,1,epochs+1,limit,4);exact=epochs*((h-1)//(limit+1));lower,proper=full.path_lower(limit,1,epochs+1)
                assert lower==cache.sampled_unary==exact and cache.new_interaction==0
                samples=[(k,) for k in names]+list(combinations(names[:6]+[b'never-a-key'],3))+[(hot,names[3],names[4])]
                worst=0
                for e in range(1,epochs+2):
                    for keys in samples:
                        if len(set(keys))!=len(keys):continue
                        worst=max(worst,assure(cache,A,B,e,keys,list(zip(raw,labels))));tested+=1
                results[limit]=dict(exact_dynamic_directory_digests=exact,fresh_max=worst,proper_new=proper)
            assert not {'nodes','roots','leaf-data'}.intersection(B.files)
    return dict(height=h,live_base_keys=len(names),new_epoch_count=epochs,checks=tested,budgets=results)


def lower_oracle():
    # Enumerate all caches over the newly born proper branches of independently generated small real tries.
    n=0;rng=Random(3451)
    for _ in range(15):
        m=rng.randrange(3,9);names=[f'edge-{i}'.encode() for i in range(m)]
        labels=[[k] for k in names]+[[rng.choice(names)] for _ in range(4)];rows=[str(i).encode() for i in range(len(labels))]
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/'index';disk.build(root,rows,[m,m+2,m+4],groups(labels));reference=FullHistory(root);freed={i for i,_ in reference.roots}
            for time in (1,2,3):
                vertices=[p for p,node in enumerate(reference.nodes) if node and node[0]==time and node[1][0]!=256 and p not in freed]
                for T in range(4):
                    estimate,proper=reference.path_lower(T,time-1,time);assert proper==len(vertices)
                    def suffices(saved):
                        heights={}
                        for p in vertices:
                            _,v,left,right,h=reference.nodes[p];heights[p]=0 if p in saved else 1+max(heights.get(left,0),heights.get(right,0))
                        return all(v<=T for v in heights.values())
                    exact=next(s for s in range(len(vertices)+1) if any(suffices(set(c)) for c in combinations(vertices,s)))
                    assert exact==estimate;n+=1
    return n


def early_changes():
    keynames=[f'ci-source-{i}'.encode() for i in range(128)];actual=pat.Directory()
    for k in keynames:actual.put(route(k),Head(1,1,bytes(32)))
    key=max(keynames,key=lambda x:len(actual.open(route(x)).siblings));depth=len(actual.open(route(key)).siblings)
    early=256;rows=[str(i).encode() for i in range(early+len(keynames)-1)];labels=[[key]]*early+[[k] for k in keynames if k!=key]
    dates=[*range(1,early+1),len(labels)]
    with TemporaryDirectory() as tmp:
        root=Path(tmp)/'index';work=disk.build(root,rows,dates,groups(labels));FullHistory(root)
        assert work['directory_forks']==len(keynames)-1 and work['unchanged_child_seeds']==1
    return dict(real_hashed_names=len(keynames),early_changes=early,late_births=len(keynames)-1,early_final_depth=depth,
                minimum_naive_early_branch_visits=early*depth,actual_total_directory_hashes=work['directory_forks'],
                total_forwarded_messages=work['timeline_messages'],total_unchanged_child_seeds=work['unchanged_child_seeds'])


def actual(case,n):
    from check_shared_native_histories import obtain
    material=obtain(case,n);area=ROOT/(case+str(n));data=area/'archive-native';full=FullHistory(data)
    end=len(full.roots)-1;bound={T:full.path_lower(T) for T in (0,1,3,7,15,31)};results={};rng=Random(n+519)
    names=sorted({k for label in material.labels for k in label});frequency={k:0 for k in names}
    for row in material.labels:
        for k in set(row):frequency[k]+=1
    common=max(names,key=lambda k:frequency[k]);allb=[(0,end),(max(0,end-2),end),(max(0,end-16),end)]
    with TemporaryDirectory(dir=area) as tmp,disk.Reader(data) as A,subset_files(data,tmp) as B:
        for low,high in sorted(set(allb)):
            measured=[]
            for cap,T in ((1,0),(1,8),(1,32),(2,8),(4,32),(4,128)):
                comp=Cache(full,low,high,T,cap);worst=checks=0
                for e in sorted({low,high,(low+high)//2}):
                    for _ in range(16):
                        keys=[common] if cap==1 and rng.randrange(2) else rng.sample(names+[b'unregistered-hot-test'],cap)
                        worst=max(worst,assure(comp,A,B,e,keys,None));checks+=1
                lower,_=full.path_lower(T,low,high)
                kept=comp.new_interaction+comp.sampled_unary
                require(kept>=lower,'sparse archive below a necessary historical path hitting bound')
                measured.append(dict(comp.metrics,allowed_keys=cap,fresh_budget=T,largest_measured_fresh=worst,
                                     verified_native_queries=checks,retained_new_directory_words=kept,per_input_lower=lower))
            results[f'{low}-{high}']=measured
        require(not {'nodes','roots','leaf-data'}.intersection(B.files),'sparse source secretly looked up a complete historical directory')
    summary=dict(full_directory_path_lower=bound,block_caches=results);(area/'hot-cache.json').write_text(json.dumps(summary,indent=2)+'\n');print(case,n,bound,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('tiny','original'));p.add_argument('case',nargs='?');p.add_argument('--n',type=int);a=p.parse_args()
    if a.action=='original':actual(a.case,a.n)
    else:
        results=dict(hot=hot_family(),greedy_hitting_oracles=lower_oracle(),late_birth=early_changes())
        ROOT.mkdir(exist_ok=True,parents=True);(ROOT/'hot-oracle.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(results),flush=True)
