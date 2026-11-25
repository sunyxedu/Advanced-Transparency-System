"""Time output-complete cache marginal calculations on the original signed RFC and Patricia cutoff histories."""

import argparse
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from statistics import median
from struct import pack
import subprocess

from check_causal_native_archive import authority
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from native_point_cache_gain import native_graph
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_cold_windows import authenticate_raw
from vindex_dated_plan import NativePlan


OUT=Path('tmp/native-cache-marginals-2026-11-25')


def clock_tree(rows,raw,dates):
    pairs=[];words=[];raw_alias=0
    seen=set()
    @lru_cache(None)
    def sub(a,n):
        nonlocal raw_alias
        if n==1:
            digest=TreeHash.leaf(rows[a]);children=()
            raw_alias+=digest in seen;seen.add(digest)
        else:
            m=split_size(n);l=sub(a,m);r=sub(a+m,n-m)
            children=l,r;digest=TreeHash.join(words[l],words[r])
        i=len(pairs);pairs.append(children);words.append(digest)
        return i
    roots=[sub(0,n) for n in dates]
    require(all(words[i]==raw.at(n).root for i,n in zip(roots,dates,strict=True)),"other native original raw input")
    sub.cache_clear()
    return pairs,roots,[1]*len(words),raw_alias


def write(path,children,roots,weights):
    with path.open('wb') as f:
        f.write(pack('>8sQQ',b'NvGain01',len(children),len(roots)))
        for i,(cs,w) in enumerate(zip(children,weights,strict=True)):
            l,r=(cs[0]+1,cs[1]+1) if cs else (0,0)
            f.write(pack('>IIBB',l,r,w,i%7==1))
        for r in roots:f.write(pack('>I',r+1))


def run(case,core,rounds):
    folder=OUT/case;folder.mkdir(parents=True,exist_ok=True)
    loc,dates,records,raw,_,size,heads=load(case)
    sig=authority(case,dates)[0]
    source='go' if case.startswith('go') else case
    require(authenticate_raw(source,len(records),raw.at(len(records)).root,sig,config('go' if source=='go' else 'sabre')[-1])==size,
            "source differs from actual public raw head")
    plan=NativePlan(loc);edges,rs,weights,inverse=native_graph(plan)
    require(all(plan.hashes[inverse[r]]==h for r,h in zip(rs[1:],heads[1:],strict=True) if r>=0),"changed original native map")
    write(folder/'map',edges,rs,weights)
    es,raw_roots,weights,duplicates=clock_tree(records,raw,dates)
    write(folder/'raw',es,raw_roots,weights)
    cpp=Path(__file__).with_name('native_cache_marginals.cpp');binary=folder/'timing'
    subprocess.run(['c++','-O3','-march=native','-std=c++20','-Wall','-Werror',cpp,'-o',binary],check=True)
    out={}
    for name in ('map','raw'):
        out[name]={}
        for k in (1,8):
            data=subprocess.check_output(['taskset','-c',str(core),binary,folder/name,str(k),str(rounds)],text=True)
            samples=[list(map(float,line.split())) for line in data.splitlines()]
            out[name][k]=dict(rows=samples,epoch_visits=int(samples[0][2]),distinct_handles=int(samples[0][3]),
                              worst_abs_difference=max(r[4] for r in samples),largest_gain=samples[0][5],
                              visible_cpu_ms=median(r[0] for r in samples)/1e6,shared_cpu_ms=median(r[1] for r in samples)/1e6,
                              interval_cpu_ms=median(r[6] for r in samples)/1e6)
    save_report(folder/'results.json',dict(case=case,source_size=size,raw=len(records),rel=len(dates),core=core,rounds=rounds,
                duplicate_original_leaf_occurrences=duplicates,results=out))
    print(case,[(s,k,round(x['visible_cpu_ms'],2),round(x['shared_cpu_ms'],2),round(x['interval_cpu_ms'],2)) for s,c in out.items() for k,x in c.items()],flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('case');cli.add_argument('--core',type=int,required=True)
    cli.add_argument('--rounds',type=int,default=7)
    a=cli.parse_args();run(a.case,a.core,a.rounds)
