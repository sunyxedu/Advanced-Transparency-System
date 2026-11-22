"""Measure the optimum and strong alternative calendars at fixed absolute deadlines on verified source output."""

import argparse
import json
from pathlib import Path
import subprocess
from time import perf_counter

from check_witness_subtree_service import execute,full_replay
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from scaled_go_direct_source import CALENDAR
from witness_fast_calendar import _extra_count,eager_fast,optimal_fast
from witness_subtree_deadlines import plan


def periodic(heads,d,h,alpha,beta,*,preserve=0,max_period=32):
    n=len(heads);best=None;tested=feasible=0
    for stride in range(1,max_period+1):
        for phase in range(stride):
            reference=[];a=0;ok=True
            ends=[*range(1,preserve+1),*range(preserve+phase+1,n+1,stride)]
            if not ends or ends[-1]!=n:ends.append(n)
            for j in ends:
                t,b=heads[j-1];tested+=int(a==0)
                if min(d[a:b])<t:ok=False;break
                reference.append((t,b));a=b
            if ok:
                feasible+=1;cost=alpha*len(reference)+beta*_extra_count(reference,d,h)
                candidate=(cost,tuple(r for _,r in reference),stride,phase)
                if best is None or candidate<best:best=candidate
    return best,tested,feasible


def run(which,out,root,sdk_run):
    start=perf_counter()
    if which=='go270':
        names,_,authority=full_replay(root)
        times=list(CALENDAR);n=len(times);h=5;alpha=beta=1
        deadlines=[t+16+16*(i%5) for i,t in enumerate(times)]
        how='raw-size deadline = original 270-release size + 16 + 16*(zero-based release mod 5)'
        prefix=times.index(45056)+1
    else:
        names,emitted,authority=full_replay(root,per_record=True)
        n=len(names);times=list(range(1,n+1));h=5;alpha=2;beta=1;prefix=0
        deadlines=[t+(8 if hit else 256) for t,hit in zip(times,emitted,strict=True)]
        how='raw-record release + 8 if the actual WASM emitted at least one key, otherwise + 256'
    replay_elapsed=perf_counter()-start
    heads=[(t,i) for i,t in enumerate(times,1)]
    profile={}
    for name,algorithm,fee in [('joint',optimal_fast,alpha),('optimal_eager',eager_fast,alpha),('fewest_full_then_subtrees',optimal_fast,n*beta+1)]:
        t=perf_counter();r=algorithm(heads,deadlines,h,head_cost=fee,subtree_cost=beta)
        profile[name]=dict(indices=r.references,eager=name=='optimal_eager',planning_seconds=perf_counter()-t,
                           enumerated_transition_candidates=r.transitions,states_per_candidate=r.max_labels)
    t=perf_counter();p,nt,nf=periodic(heads,deadlines,h,alpha,beta,preserve=prefix,max_period=24 if which=='go49152' else 48)
    profile['best_periodic']=dict(indices=p[1],eager=False,period=p[2],phase=p[3],evaluated=nt,feasible=nf,planning_seconds=perf_counter()-t)
    if profile['optimal_eager']['indices']!=profile['joint']['indices']:
        profile['optimal_eager_then_defer']=dict(indices=profile['optimal_eager']['indices'],eager=False)
    tree=Directory(TreeHash,True)
    for row in names:tree.append_leaf(TreeHash.leaf(row))
    where=out/which;where.mkdir(parents=True,exist_ok=True);sdk=out/'witness-sdk'
    origin='research.invalid/'+which+'/'+authority['policy']
    empirical={}
    for label,row in profile.items():
        indices=row.pop('indices');chosen=tuple(heads[i-1] for i in indices)
        deadlines_for_plan=dict(enumerate(deadlines));a=0
        if row.pop('eager'):
            for t,b in chosen:
                for i in range(a,b):deadlines_for_plan[i]=t
                a=b
        schedule=plan(chosen,deadlines_for_plan,h)
        R,S=len(chosen),len(schedule.seals)
        data=dict(**row,full=R,extra=S,total=alpha*R+beta*S,operator_plus_single_witness_crypto_calls=2*R+S,
                  retained_undated_subtree_certificates=len(schedule.retained()),free_rows=len(schedule.free),
                  archive_perfect_joins=n-n.bit_count(),reference_peak_folds=sum(i.bit_count()-1 for i in indices))
        if sdk_run and label in ('joint','optimal_eager','fewest_full_then_subtrees','best_periodic'):
            folder=where/label;folder.mkdir(parents=True,exist_ok=True)
            # Mutually exclusive schedules are separate local signers so none issues a smaller
            # timestamped head after a different experiment has already advanced further.
            pub=folder/'keys.public';priv=folder/'keys.private'
            if not pub.exists() or not priv.exists():subprocess.run([sdk,'keys',origin,folder],check=True)
            anchored=[(t,i,tree.at(i).root) for t,i in chosen]
            started=perf_counter()
            signed=execute(sdk,folder,origin,priv,pub,names,anchored,schedule)
            data['sdk_including_positive_and_negative_reads_seconds']=perf_counter()-started
            data['sdk']=signed
            require(signed['Extra']==S and signed['Heads']==R,'wrong actual published signatures')
        empirical[label]=data
    require(all(empirical['joint']['total']<=v['total'] for v in empirical.values()),'nonminimal publication calendar')
    return dict(source=authority,independently_replayed=which,domain=n,source_replay_and_reconstruction_seconds=replay_elapsed,
                legitimate_reference_candidates=n,objective=dict(full=alpha,subtree=beta,max_inclusion_hashes=h),
                deadlines=how,selected_unseen_future_requires_offline_deadlines=True,terminal_history=tree.at(n).root.hex(),plans=empirical)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go270','go49152'))
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--out',type=Path,default=Path('tmp/witnessed-semantic-subtrees-2026-11-22'))
    p.add_argument('--native',action='store_true');a=p.parse_args();print(json.dumps(run(a.case,a.out,a.root,a.native),sort_keys=True))
