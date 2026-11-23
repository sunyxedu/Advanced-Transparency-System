"""Compare stronger native archival bounds, exhaustive optima, and original issued cold responses."""

import argparse
from copy import copy
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
from time import perf_counter

from alphabetic_source import compact_claim
from check_shared_native_histories import querysets
from check_shared_successor import material
from check_shared_successor_cold import detached
import external_prefix_caps as caps
import extended_successor as chain
from native_crossover_reader import carriage
import shared_chronology_evidence as raw
import shared_successor_queries as service
import shared_window_codec as codec
from shared_window_service import pack_questions,release
from snapshot_window_service import parameters
from successor_archive_components import Block,_joint_response,_paths,cycle_bound,odd_cycles,separate,solve,value,verify_cycle_prices
from successor_path_archive import PathChoices,all_demands,dump,load,needed_words,retain,session_stops


OUT=Path('tmp/successor-components-2026-11-23')
PRIOR=Path('tmp/successor-paths-2026-11-23')


def _lp(model):
    from scipy.optimize import linprog
    n=len(model.weights)
    if not n:return 0
    matrix=[];limits=[]
    def constraint(terms,b):
        row=[0]*n
        for i,a in terms:row[i]+=a
        matrix.append(row);limits.append(b)
    bounds=[(0,1)]*n
    for i,p in enumerate(model.parents):
        if p is not None:constraint(((i,1),(p,-1)),0)
    for g in model.groups:
        constraint([(model.leaves[v],-1) for v in g],-1)
        if len(g)==1 or g[0][0]==g[-1][0]:
            # Intersect full ancestor sets instead of using the implementation's LCA routine.
            paths=[]
            for stop in g:
                x=model.leaves[stop];s=set()
                while x is not None:s.add(x);x=model.parents[x]
                paths.append(s)
            for i in set.intersection(*paths):bounds[i]=(1,1)
    result=linprog(model.weights,A_ub=matrix,b_ub=limits,bounds=bounds,method='highs')
    assert result.success and abs(round(2*result.fun)-2*result.fun)<1e-6
    return round(2*result.fun)


def tiny():
    rng=Random(712442);checked=nonbip=0
    for sizes in ((1,1),(2,3),(4,5),(7,8),(9,6),(12,3,6)):
        universe=[(k,i) for k,n in enumerate(sizes) for i in range(n)]
        for j in range(55):
            gs=[tuple(rng.sample(universe,rng.randint(1,2))) for _ in range(rng.randint(0,9))]
            m=PathChoices(sizes,gs);groups=m.groups
            actual=min(len(needed_words(sizes,set(v))) for v in product(*groups))
            s,report=solve(m,exact_conflicts=8)
            assert all(s.points.intersection(g) for g in groups)
            assert s.words==m.cost(s.points)==len(needed_words(sizes,s.points))==actual==s.twice_lower//2
            if j%4==0:assert report['strengthened_lp_twice']==_lp(m)
            nonbip+=sum(not z['bipartite'] for z in report['components']);checked+=1
    # An odd dependency cycle across three trees, including a residual local LP half.
    m=PathChoices((2,2,2),[[(0,0),(1,0)],[(1,0),(2,0)],[(2,0),(0,0)]])
    r,s=solve(m);assert s['strengthened_lp_twice']==3 and r.words==2 and r.twice_lower==4
    b=separate(m).blocks[0];bounds,_,certificate=cycle_bound(b,odd_cycles(b,32))
    assert bounds==2 and certificate['multipliers']
    assert verify_cycle_prices(b,certificate)==bounds
    # Price a pair of live chains against a third fixed selector in the same native subtrees.
    for _ in range(100):
        parents=[];weights=[];owners=[];points={};seqs=[[],[]];outside=set()
        for j in range(rng.randint(3,5)):
            p=len(weights);parents.append(-1);weights.append(rng.randrange(5));owners.append(j)
            for k in range(3):
                if rng.random()<.25:continue
                v=len(weights);parents.append(p);weights.append(rng.randrange(5));owners.append(j);points[v]=(0,v)
                if k<2:seqs[k].append(v)
                elif rng.randrange(2):outside.add(v)
        seqs=[x for x in seqs if x];edges=[(a,b) for x in seqs for a,b in zip(x,x[1:])]
        block=Block(tuple(range(len(weights))),tuple(weights),tuple(parents),tuple(owners),tuple(edges),points,())
        paths=_paths(block);counts=[0]*len(weights)
        for v in outside:
            for p in paths[v]:counts[p]+=1
        picked,cost=_joint_response(block,paths,counts,seqs)
        eligible=[v for x in seqs for v in x];expected=None
        for mask in range(1<<len(eligible)):
            trial={x for j,x in enumerate(eligible) if mask>>j&1}
            if all(a in trial or b in trial for a,b in edges):
                price=value(block,trial|outside)-value(block,outside),len(trial)
                if expected is None or price<expected:expected=price
        assert (cost,len(picked))==expected and all(a in picked or b in picked for a,b in edges)
    print(checked,'independent brute path-set optima; 100 conditional sweep optima; odd-cycle certificate;',
          nonbip,'random nonbipartite blocks')


def queries(s,index,parent,credential,chosen,tables,case,n,area):
    stat={}
    for name,(qs,golden) in querysets(s,case,n).items():
        request=area/(name+'.request');request.write_bytes(codec.encode(pack_questions(qs))[0])
        p,header=service.prepare(s,index,'ordinary',qs);source=s.sources['ordinary']
        ids=sorted({source[1].index,*(r[0] for r in qs)})
        views={e:s.views['ordinary'][e] for e in ids}
        size,root,_=release('ordinary',views[source[1].index])
        normalized,pins=parameters('ordinary',source,views,qs,size,root)
        certified={v.size:v.raw for v in views.values()}
        thin=copy(index);thin.occ,thin.term=tables
        p=copy(p);p.index=thin
        bands=session_stops(p,chosen)
        body,w=chain.make(p,bands,s.raw,compact=True);combined=[*header,body]
        ans=chain.read(index.occ.count,len(index.names),index.occ.root(),index.term.root(),p.queries,n,
                       lambda records:raw.verify(pins,certified,records,header[2]),body)
        assert [sha256(caps.encode(ans[k,l,h,f])).digest() for k,l,h,f in normalized]==golden
        stat[name]=dict(queries=len(qs),warm=len(codec.encode(combined)[0]),transitions=w['edges'])
        if credential:
            a,b,_=carriage([b'SCshare1',credential.read_bytes(),s.signature,
                            [1,parent,compact_claim('ordinary',source,qs),combined]])
            path=area/(name+'.wire');path.write_bytes(min((a,b),key=len))
            check=detached(case,'ordinary',request,path)
            assert check.returncode==0,check.stderr[-500:]
            assert caps.decode(check.stdout)==golden
            stat[name]['cold']=path.stat().st_size
    return stat


def census(case,n,limit,cycles,pair_sweeps,mip_seconds):
    s,index,parent,cert,_,_=material(case,n);dims=index.occ.count,index.term.count
    area=OUT/(case+str(n));area.mkdir(exist_ok=True,parents=True)
    old=PRIOR/area.name;old_report=json.loads((old/'verified.json').read_text());seeds=[]
    for name in ('cut','alternating'):
        chosen,table=load((old/(name+'.archive')).read_bytes(),dims);seeds.append(chosen)
        assert sum(len(t.words) for t in table)==old_report['archives'][name]['words']
    m=PathChoices(dims,all_demands(index));t=perf_counter()
    answer,diagnostic=solve(m,seeds=seeds,branch_limit=limit,cycle_limit=cycles,pair_sweeps=pair_sweeps,
                            mip_seconds=mip_seconds);elapsed=perf_counter()-t
    for block,report in zip(separate(m).blocks,diagnostic['components'],strict=True):
        certificate=report.get('cycle_bound',{})
        if certificate.get('multipliers'):
            lower=verify_cycle_prices(block,certificate);assert 2*lower<=report['twice_lower']
    archive=dump(answer.points,retain(index,answer.points));path=area/'components.archive';path.write_bytes(archive)
    selected,tables=load(path.read_bytes(),dims)
    assert selected==answer.points and len(needed_words(dims,selected))==answer.words
    result=dict(**diagnostic,words=answer.words,lower=(answer.twice_lower+1)//2,exact=answer.twice_lower==2*answer.words,
                stops=len(selected),bytes=len(archive),seconds=elapsed,prior=old_report['archives'],
                prior_twice_lower=old_report['twice_lower'])
    (area/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    print(area.name,result['words'],result['lower'],result['bytes'],elapsed,flush=True)
    result['verified']=queries(s,index,parent,cert,selected,tables,case,n,area)
    (area/'results.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case',choices=('tiny','sabre','go'))
    a.add_argument('n',nargs='?',type=int);a.add_argument('--branches',type=int,default=16)
    a.add_argument('--cycles',type=int,default=0);a.add_argument('--pair-sweeps',type=int,default=0)
    a.add_argument('--mip-seconds',type=float,default=0);opt=a.parse_args()
    if opt.case=='tiny':tiny()
    else:census(opt.case,opt.n,opt.branches,opt.cycles,opt.pair_sweeps,opt.mip_seconds)
