"""Exact historical single-window prices for a given native triple and finite calendar cover choices."""

import argparse
from itertools import accumulate
import json
from pathlib import Path

from ct_cold_disclosure import TreeHash
import flat_sorted_source as flat
from frequency_range_layout import FrequencyLayout
from original_extension_indexes import build_case
from pascal_range_index import Layout,exact_height
from snapshot_hash_archive import Archive


POLICIES=('single','color0','color1','color2','per_key','key_choice','query_choice',
          'per_key_catalog','key_choice_catalog','query_choice_catalog')


def all_ages(family,one,size):
    """At every raw cutoff enumerate full ranges by their last record, and gaps by their first eligible cutoff."""
    costs={name:[0]*(size+1) for name in POLICIES}
    views=[one,*family.layouts]
    turns=[v.directions() for v in views]
    n=one.count
    if not n or not size:
        return costs
    fees=(2,2,1)
    def adjacent(k):
        a,b=max(0,k-1),min(n-1,k)
        return [d[a][1]+d[b][0] for d in turns]
    def record(t,color,each,best,best_cat,history):
        for i,v in enumerate(each):
            history[i]=max(history[i],v)
        local=history[1:]
        values=(*each,each[1+color],min(local),best,each[1+color]+fees[color],
                min(a+b for a,b in zip(local,fees)),best_cat)
        for label,v in zip(POLICIES,values,strict=True):
            costs[label][t]=max(costs[label][t],v)
    def pair(t,k,color,history):
        each=adjacent(k)
        v=each[1:]
        record(t,color,each,min(v),min(a+b for a,b in zip(v,fees)),history)
    for k,(a,e) in enumerate(family.groups):
        color=k%3
        history=[0]*4
        if one.keys[a][1]>0:
            pair(1,a,color,history)
        if (not a and family.keys[0]>0) or (a and family.keys[k]-family.keys[k-1]>1):
            pair(1,a,color,[0]*4)
        if e==n and family.keys[-1]<(1<<256)-1:
            pair(1,e,color,[0]*4)
        maxima=[0]*4
        past={}
        for j in range(a,e):
            lo,hi=max(0,j-1),min(n-1,j+1)
            left=[d[lo][1] for d in turns]
            right=[d[hi][0] for d in turns]
            maxima=[max(u,v) for u,v in zip(maxima,left)]
            key=left[1],left[2]
            past[key]=max(past.get(key,-1),left[3])
            latest=adjacent(j+1)
            each=[max(a+b,c) for a,b,c in zip(maxima,right,latest,strict=True)]
            best=min(latest[1:])
            best_cat=min(a+b for a,b in zip(latest[1:],fees))
            for (x,y),z in past.items():
                p,q,r=x+right[1],y+right[2],z+right[3]
                best=max(best,min(p,q,r))
                best_cat=max(best_cat,min(p+fees[0],q+fees[1],r+fees[2]))
            record(one.keys[j][1]+1,color,each,best,best_cat,history)
    return {label:list(accumulate(values,max)) for label,values in costs.items()}


def checked_tiny():
    samples=[(7,0),(5,1),(5,2),(1,3),(5,3),(3,5),(2,6),(5,6)]
    end=8
    rows=sorted((k,p,TreeHash.leaf(bytes([p]))) for k,p in samples)
    f=FrequencyLayout(rows)
    one=Layout(rows,mode='exact')
    views=[one,*f.layouts]
    turns=[v.directions() for v in views]
    got=all_ages(f,one,end)
    for t in range(end+1):
        expected={k:0 for k in POLICIES}
        for k in range(9):
            history=[0]*3
            for lo in range(t+1):
                for hi in range(lo+1,t+1):
                    for last in (False,True):
                        a,_=one.selected([(k,lo,hi,last)],end)
                        values=[d[a[0]][1]+d[a[-1]][0] for d in turns]
                        for i,lab in enumerate(POLICIES[:4]):
                            expected[lab]=max(expected[lab],values[i])
                        v=values[1:]
                        c=f.color(k)
                        plus=[v[0]+2,v[1]+2,v[2]+1]
                        expected['per_key']=max(expected['per_key'],v[c])
                        expected['per_key_catalog']=max(expected['per_key_catalog'],plus[c])
                        expected['query_choice']=max(expected['query_choice'],min(v))
                        expected['query_choice_catalog']=max(expected['query_choice_catalog'],min(plus))
                        history=[max(x,y) for x,y in zip(history,v)]
            expected['key_choice']=max(expected['key_choice'],min(history))
            if t:
                expected['key_choice_catalog']=max(expected['key_choice_catalog'],
                                                   min(x+y for x,y in zip(history,(2,2,1))))
        assert {k:v[t] for k,v in got.items()}==expected,(t,expected,{k:v[t] for k,v in got.items()})


def controls(frames,raw_end,*,complete):
    rows=sorted((r for frame in frames for r in frame),key=lambda r:(r[1],r[0]))
    by_pos={}
    for row in rows:
        by_pos.setdefault(row[1],[]).append(row)
    p=0
    freq={}
    # A monotone structural upper for the sum of all three alignments.
    weight=0
    counts=[0]
    profiles=[(0,0,0)]
    for i in range(raw_end):
        for k,_,_ in by_pos.get(i,()):
            if k in freq:
                weight-=1<<exact_height(freq[k]+2)
            freq[k]=freq.get(k,0)+1
            weight+=1<<exact_height(freq[k]+2)
            p+=1
        counts.append(p)
        profiles.append((exact_height(p),max(0,p+weight-1).bit_length(),p.bit_length()))
    ends=[i for i in range(raw_end) if (counts[i]!=counts[i+1] if complete else profiles[i]!=profiles[i+1])]
    ends.append(raw_end)
    lo=0
    current=[]
    candidates=[]
    for end in ends:
        for pos in range(lo,end):
            current.extend(by_pos.get(pos,()))
        lo=end
        f=FrequencyLayout(current)
        one=Layout(current,mode='exact')
        ages=all_ages(f,one,end)
        earliest={}
        for slack in (0,1,2,3):
            earliest[slack]={name:1+max((i for i,(value,h) in enumerate(zip(series,profiles))
                                         if value>h[0]+slack),default=-1)
                             for name,series in ages.items()}
        candidates.append((end,earliest))
    def choose(labels,slack):
        opts=[[] for _ in range(raw_end+1)]
        for end,at in candidates:
            for label,w in labels:
                left=at[slack][label]
                if left<=end:
                    opts[left].append((end,w,label))
        # All previously feasible endpoints stay eligible as the first still-uncovered old size increases.
        tree=[(10**12,None)]*(raw_end+2)
        tree[-1]=(0,None)
        available={}
        for left,edges in enumerate(opts):
            for end,w,label in edges:
                available.setdefault(w,[]).append((left,end,label))
        # At a fixed root cost the furthest attainable endpoint dominates any shorter one.
        reach={}
        for w,items in available.items():
            current_end=-1
            label=None
            best=[]
            at=0
            for old in range(raw_end+1):
                while at<len(items) and items[at][0]<=old:
                    _,end,name=items[at]
                    if end>current_end:
                        current_end,label=end,name
                    at+=1
                best.append((current_end,label))
            reach[w]=best
        for old in range(raw_end,-1,-1):
            choices=[]
            for w,allowed in reach.items():
                end,name=allowed[old]
                if end>=old:
                    choices.append((w+tree[end+1][0],(end,w,name)))
            if choices:
                tree[old]=min(choices)
        plan=[]
        i=0
        while i<=raw_end:
            e,w,label=tree[i][1]
            plan.append([i,e,w,label])
            i=e+1
        return dict(native_roots=tree[0][0],cuts=len(plan),schedule=plan)
    result={}
    singles=[(s,1) for s in POLICIES[:4]]
    for slack in (0,1,2,3):
        result[slack]={
            'one_exact_shape':choose([('single',1)],slack),
            'one_from_four_shapes':choose(singles,slack),
            'plus_prescribed_key_triple':choose([*singles,('per_key',3)],slack),
            'plus_best_per_key_triple':choose([*singles,('key_choice',3)],slack),
            'plus_query_routed_triple':choose([*singles,('query_choice',3)],slack),
            'plus_triple_with_authentication':choose([*singles,('query_choice_catalog',3)],slack)}
    return dict(raw_rows=raw_end,postings=counts[-1],distinct_sizes_checked=len(ends),
                every_distinct_attainable_snapshot=complete,result=result)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large','tiny'))
    p.add_argument('end',type=int,nargs='?')
    p.add_argument('--out',type=Path,default=Path('tmp/age-adaptive-covers-2026-11-22'))
    arg=p.parse_args()
    checked_tiny()
    if arg.case=='tiny':
        print('all historical endpoint costs checked')
    else:
        if arg.case=='large':
            import check_scaled_go_trace as original
            from check_snapshot_hash_archive import source_frames
            from scaled_go_direct_source import CALENDAR
            raw,_,labels,_,_,_,_=original.build(Path('tmp/go-scaled-direct-2026-11-22'),save=False)
            output=controls(source_frames(raw,labels,CALENDAR),len(raw),complete=False)
        else:
            s=build_case(arg.case,arg.end)
            m=flat.Material(s,Archive())
            output=controls(m.records,arg.end,complete=True)
        arg.out.mkdir(parents=True,exist_ok=True)
        file=arg.out/(arg.case+str(arg.end or '')+'-frequency-schedules.json')
        file.write_text(json.dumps(output,sort_keys=True)+'\n')
        print(file)
