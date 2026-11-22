"""Exact finite range-point tariffs, with starting-state hashes and outside-boundary disclosures charged separately."""

import argparse
from collections import Counter
import json
from pathlib import Path

from check_snapshot_hash_archive import source_frames
from measure_run_source_controls import large_source
from rank_page_cover import split_size
from single_successor_index import Index,point_sections
from successor_rank_layout import Shape,budget
from single_successor_source import ROOT,stage


def depths(n):
    result=[0]*n
    todo=[(0,n,0)] if n else []
    while todo:
        first,width,h=todo.pop()
        if width==1:result[first]=h
        else:
            cut=split_size(width)
            todo.extend(((first,cut,h+1),(first+cut,width-cut,h+1)))
    return result


def make(a):
    n,d=len(a.rows),len(a.names)
    g,td=depths(n),depths(d+1)
    count=n*(n+1)//2
    rank_sum=sum((j+1)*h+j for j,h in enumerate(g))
    rank_max=max((h+int(j>0) for j,h in enumerate(g)),default=0)
    rank_mean=rank_sum/count if count else 0
    savings=Counter();work=Counter();max_optional=Counter()
    for j,h in enumerate(g):
        path=point_sections(n,j)
        for label,cap in [('free',1),('all',n)]:
            known=[(a,w) for a,w,left in path if not left and w<=cap]
            savings[label]+=sum(a+2 for a,w in known)
            work[label]+=sum((a+2)*(w-1) for a,w in known)
            max_optional[label]=max(max_optional[label],h+int(j>0)-sum(a>=max(0,j-1) for a,w in known))
    options={k:dict(total_point_plus_seed=rank_sum-savings[k],mean_point_plus_seed=(rank_sum-savings[k])/max(1,count),
                    maximum=max_optional[k],extra_reconstruction_joins=work[k]) for k in ('free','all')}
    opt=Shape.make(n,True)
    opt_min=opt_sum=opt_free=0
    for j in range(n):
        path=opt.path(j);depth=len(path)
        left=[(x,w) for x,w,l in path if not l]
        opt_min=max(opt_min,depth+int(j>0)-sum(x>=max(0,j-1) for x,w in left))
        base=(j+1)*depth+j
        opt_sum+=base-sum(x+2 for x,w in left)
        opt_free+=base-sum(x+2 for x,w in left if w==1)
    assert opt_min==budget(n)
    options['optimized_all']=dict(maximum=opt_min,total_point_plus_seed=opt_sum,mean_point_plus_seed=opt_sum/max(1,count))
    options['optimized_free']=dict(maximum=opt_min,total_point_plus_seed=opt_free,mean_point_plus_seed=opt_free/max(1,count))
    ky=Counter();highest=Counter()
    witness={}
    offset=0
    for key in a.names:
        ps=a.by_key[key]
        before_offset=offset
        for j,pos in enumerate(ps):
            m=j+1
            kg=(td[a.head_id[key]] if m==len(ps) else g[a.occ_id[key,ps[m]]])
            adj=int(m==len(ps) and a.next[key] is not None)
            b=before_offset+m
            primary=g[min(b,n-1)]
            # s0=a>0 transmits the left raw digest. s1=a>1 also transmits an initial prefix hash.
            lefts=max(0,m-max(0,1-before_offset))
            seeds=max(0,m-max(0,2-before_offset))
            extra=int(b<n)
            foreign_after=int(b<n and a.keys[b][0]!=key)
            foreign_before=int(before_offset>0)
            ky['windows']+=m
            ky['total_returned_tuples']+=m*(m+1)//2
            ky['perkey_hidden_point_siblings']+=m*kg
            ky['perkey_prefix_hashes']+=j
            ky['perkey_terminal_next_routes']+=m*adj
            ky['global_hidden_point_siblings']+=m*primary
            ky['global_extra_raw_hashes']+=m*extra+lefts
            ky['global_prefix_hashes']+=seeds
            ky['global_outside_foreign_route_words']+=m*foreign_after+foreign_before
            q={'perkey_path':kg,'perkey_path_and_seed':kg+int(j>0),
               'perkey_all_hash_or_foreign_route_words':kg+int(j>0)+adj,
               'global_path_and_extra_digests':primary+extra+int(before_offset+j>0)+int(before_offset+j>1)}
            for name,value in q.items():
                if name not in highest or value>highest[name]:
                    highest[name]=value;witness[name]=[key,pos,pos+1]
        offset+=len(ps)
    ky['perkey_path_plus_seed']=ky['perkey_hidden_point_siblings']+ky['perkey_prefix_hashes']
    ky['perkey_all_hash_or_foreign_route_words']=ky['perkey_path_plus_seed']+ky['perkey_terminal_next_routes']
    return dict(global_ranks=dict(windows=count,nonempty_max_point_plus_seed=rank_max,
                                  mean_point_plus_seed=rank_mean,total_point_plus_seed=rank_sum,
                                  all_returned_tuples=n*(n+1)*(n+2)//6,known_subtree_options=options),
                keyed_complete=dict(totals=dict(ky),maxima=dict(highest),
                                    witnesses={k:[hex(v[0]),*v[1:]] for k,v in witness.items()}))


def run(case,n):
    if n==49152:
        s=large_source()
        rows=source_frames(s.raw,s.labels,[n])[0]
        a=Index(sorted(rows))
    else:s,a,*_=stage(case,n,'global')
    metrics=make(a)
    native_file=Path('tmp/pascal-ranges-2026-11-22')/(('large' if n==49152 else case)+str(n)+'.json')
    previous=json.loads(native_file.read_bytes())
    assert previous['occurrences']==len(a.rows) and previous['all_complete_windows']['pascal']['windows']==metrics['keyed_complete']['totals']['windows']
    metrics.update(records=n,occurrences=len(a.rows),keys=len(a.names),plain_minimax=previous['permitted_range_optimum'],
                   existing_complete=previous['all_complete_windows'])
    out=ROOT/(case+str(n));out.mkdir(parents=True,exist_ok=True)
    (out/'geometry.json').write_text(json.dumps(metrics,indent=2)+'\n')
    print(n,metrics['global_ranks'],metrics['keyed_complete']['maxima'],metrics['keyed_complete']['totals'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
