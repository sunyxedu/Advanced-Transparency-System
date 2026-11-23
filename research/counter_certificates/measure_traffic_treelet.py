"""Measure an optimized layout through the same persisted native directory and old-key lookup as the published controls."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import process_time
from measure_traffic_aware_merkle import birth_table,inputs,replay
from traffic_treelet import Optimizer,evaluate,signatures


def run(case,mode,k,area,stay,fee):
    frames,cut,meta = inputs(case)
    if mode=='future':
        end,issue,old = len(frames),1,False
    elif mode=='half':
        end = len(frames)//2
        issue,old = end+1,False
    else:
        end = meta['training_early']
        issue,old = end+1,mode=='seen'
    area.mkdir(parents=True,exist_ok=True)
    born,book = birth_table(frames,area)
    history = [tuple(k for k,prior,_ in rows if not old or prior is not None) for rows in frames[:end]]
    extra = {}

    def fit(t):
        shape = t.best_first()
        masks = signatures(history,t.names)
        baseline,height,original = evaluate(shape,masks,pruned=mode=='future')
        tracker = Optimizer(shape,masks,width=k,pruned=mode=='future',protect_equal=True,migration=fee)
        started = process_time()
        ans = tracker.best()
        if stay and ans.height>height:
            ans = tracker.best(height)
        after,depth,nodes = evaluate(ans.shape,masks,pruned=mode=='future')
        assert after+fee*len(nodes-original)==ans.cost and depth==ans.height
        assert not stay or depth<=height
        extra.update(trained_keys=len(t.names),baseline=baseline,improved=after,
                     before_height=height,after_height=depth,old_internal_subtrees=len(original),
                     changed_internal_subtrees=len(nodes-original),tariff=ans.cost,
                     optimized_seconds=process_time()-started,tables=tracker.tables)
        return ans.shape

    name = f'treelet{k}-{mode}-fee{fee}'+('-cap' if stay else '')
    rep = replay(case,name,'explicit',frames,born,book,cut,meta,area,only_existing=old,shape_builder=fit,
                 refreshes={issue:(0,end)})
    picked = {field:rep[field] for field in ('min_update_forks','multiproof_siblings','native_calls_including_birth',
                              'sha_blocks_including_birth','archive_including_locator','training_cpu',
                              'producer_cpu_including_training','directory_sha256','locator_sha256')}
    extra.update(mode=mode,width=k,stay=stay,fee=fee,training_end=end,physical_issue=issue,measured=picked)
    (area/(name+'.json')).write_text(json.dumps(extra,indent=2)+'\n')
    print(json.dumps(extra),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','noisy'));p.add_argument('mode',choices=('future','early','seen','half'))
    p.add_argument('width',type=int);p.add_argument('out',type=Path)
    p.add_argument('--no-cap',dest='cap',action='store_false');p.add_argument('--fee',type=int,default=0)
    a=p.parse_args()
    run(a.case,a.mode,a.width,a.out,a.cap,a.fee)
