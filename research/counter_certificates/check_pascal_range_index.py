"""Compare exact range capacity, arbitrary native tree shapes, and source-derived complete windows."""

import argparse
from bisect import bisect_right
import json
from pathlib import Path
from random import Random
from types import SimpleNamespace

from check_binary_batch_optimum import shapes
from check_snapshot_hash_archive import source_frames
import compact_snapshot_hash as compact
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from pascal_range_index import Layout,capacity,exact_height,parameters,worst_runs
import shared_window_codec as codec
from snapshot_hash_archive import Archive,read


def direct_capacity(h):
    tails=[]
    for word in range(1<<h):
        weight=word.bit_count()
        i=bisect_right(tails,weight)
        if i==len(tails):
            tails.append(weight)
        else:
            tails[i]=weight
    return len(tails)


def turns(shape):
    if shape is None:
        return [(0,0)]
    a,b=map(turns,shape)
    return [(l+1,r) for l,r in a]+[(l,r+1) for l,r in b]


def batches(shapes_,mask,base):
    if shapes_ is None:
        return 1, int(bool(mask>>base&1)),0
    a,s,l=batches(shapes_[0],mask,base)
    b,t,r=batches(shapes_[1],mask,base+a)
    return a+b,s+t,l+r+int(bool(s)!=bool(t))


def test():
    small=searched=reachable=0
    for h in range(17):
        assert direct_capacity(h)==capacity(h,h,h)
    for n in range(1,10):
        best=10**8
        multi=[10**8]*4
        for shape in shapes(n):
            paths=turns(shape)
            worst=max(paths[i][1]+paths[j][0] for i in range(n) for j in range(i,n))
            best=min(best,worst)
            if n<=8:
                profile=[0]*4
                for mask in range(1,1<<n):
                    k=(mask & ~(mask<<1)).bit_count()
                    h=batches(shape,mask,0)[2]
                    for c in range(k,4):
                        profile[c]=max(profile[c],h)
                    small+=1
                assert profile[1]==worst
                multi=[min(a,b) for a,b in zip(multi,profile)]
            searched+=1
        assert best==exact_height(n)
        for budget in range(1,min(n,3)+1):
            q=n//budget
            if n<=8:
                assert multi[budget]>=budget*(exact_height(q)-2)
            rows=[(1,i,TreeHash.leaf(bytes([i]))) for i in range(n)]
            fixed=Layout(rows,'pascal',budget)
            cost,mask=worst_runs(fixed.root,budget)
            selected=[i for i in range(n) if mask>>i&1]
            assert sum(type(x) is list and x[0]==0 for x in fixed.cut(selected))==cost
            proof=2*budget*max(parameters((n+budget-1)//budget))+budget-1
            assert cost<=proof
            reachable+=1
    return dict(exhaustive_binary_shapes=searched,exhaustive_shape_subsets=small,
                direct_popcount_words=sum(1<<h for h in range(17)),multi_interval_witnesses=reachable)


def dataset(case,n):
    if case=='large':
        from check_scaled_go_trace import build
        from scaled_go_direct_source import CALENDAR
        raw,_,labels,_,_,_,_=build(Path('tmp/go-scaled-direct-2026-11-22'),save=False)
        return raw,labels,CALENDAR
    from check_sorted_edit_source import load
    s=load(case,n)
    return s.raw,s.labels,[x.size for x in s.views['ordinary'][1:]]


def sizes(q,raw,truth,layouts):
    import pascal_range_wire as ordinal
    result={}
    for name,(layout,head) in layouts.items():
        p=layout.prove(q,raw)
        assert read(head,q,p)==truth
        hidden=sum(type(n) is list and n[0]==0 for n in p[1])
        pub=compact.compact(head,q,p)
        wire,_=codec.encode(pub)
        assert read(head,q,codec.decode(wire))==truth
        result[name]=dict(hidden=hidden,hash_joins=p[1].count(2),warm_bytes=len(wire))
        if name!='original_flat':
            mode=name if name in ('exact','rfc') else 'pascal'
            groups={'eight':8,'thirtytwo':32}.get(name,1)
            compact_ranks=ordinal.encode(head,q,p)
            by_rank,_=codec.encode(compact_ranks)
            assert ordinal.read(head,q,codec.decode(by_rank),mode=mode,groups=groups)==truth
            result[name]['canonical_ordinal_bytes']=len(by_rank)
    return result


def evaluate(case,n,out):
    raw,labels,calendar=dataset(case,n)
    frames=source_frames(raw,labels,calendar)
    arc=Archive()
    for stop,rows in zip(calendar,frames,strict=True):
        arc.publish(stop,rows)
    end=calendar[-1]
    rows=[item for frame in frames for item in frame]
    keys=sorted((k,p) for k,p,_ in rows)
    store={}
    for name,mode,groups in [('rfc','rfc',1),('pascal','pascal',1),('exact','exact',1),
                             ('eight','pascal',8),('thirtytwo','pascal',32)]:
        lay=Layout(rows,mode,groups)
        head=SimpleNamespace(size=end,count=len(rows),digest=lay.digest)
        store[name]=lay,head
    native=arc.snapshot(len(calendar))
    store['original_flat']=native,native.head
    directions={k:v.directions() for k,(v,_) in store.items() if k!='original_flat'}
    worst={}
    for k in directions:
        v=store[k][0]
        h,i,j=v.worst_interval()
        proof=v.cut(list(range(i,j)))
        assert sum(type(item) is list and item[0]==0 for item in proof)==h
        worst[k]=dict(maximum=h,first=i,stop=j,root=v.digest.hex())
    empties=[]
    for i in range(1,len(keys)):
        (a,p),(b,r)=keys[i-1:i+1]
        if a==b and r>p+1:
            empties.append((i-1,a,p+1,r))
        elif a!=b:
            if p+1<end:
                empties.append((i-1,a,p+1,p+2))
            elif r>0:
                empties.append((i-1,b,0,r))
    from pascal_window_cost import native_directions,real_complete
    directions['original_flat']=native_directions(native)
    def difficulty(entry):
        i=entry[0]
        return directions['rfc'][i][1]+directions['rfc'][i+1][0]
    extremes=sorted(empties,key=lambda e:(-difficulty(e),e[0]))
    rng=Random(97)
    def costs(other):
        return [directions[other][i][1]+directions[other][i+1][0] for i,*_ in empties]
    summary={k:dict(maximum=max(costs(k),default=0),sum=sum(costs(k))) for k in directions}
    workloads={}
    for label,examples in [('rfc_worst',extremes[:1]),('rfc_32',extremes[:32]),
                           ('uniform_64',rng.sample(empties,min(64,len(empties))))]:
        q=[(k,lo,hi,False) for _,k,lo,hi in examples]
        workloads[label]=sizes(q,raw,tuple(() for _ in q),store)
    names=sorted({x for names in labels for x in names})
    positions={k:[] for k in names}
    for i,fields in enumerate(labels):
        for name in set(fields):
            positions[name].append(i)
    popular=max(names,key=lambda x:(len(positions[x]),x))
    for label,selected in [('popular',[popular]),('random_full',rng.sample(names,min(32,len(names))))]:
        q=[(route(key),0,end,False) for key in selected]
        truth=tuple(tuple((i,raw[i]) for i in positions[k]) for k in selected)
        workloads[label]=sizes(q,raw,truth,store)
    actual_ranges={}
    route_windows={}
    for name,d in directions.items():
        actual_ranges[name],route_windows[name]=real_complete(keys,d)
    for name in ('rfc','pascal','exact','original_flat'):
        for k in (1,32):
            choices=route_windows[name][:k]
            q=[(route_,lo,hi,False) for _,_,route_,lo,hi in choices]
            positions_by_route={route(key):pos for key,pos in positions.items()}
            truth=tuple(tuple((i,raw[i]) for i in positions_by_route[key] if lo<=i<hi) for key,lo,hi,_ in q)
            workloads[name+'_range_'+str(k)]=sizes(q,raw,truth,store)
    fronts={}
    for name in ('rfc','pascal','exact','eight','thirtytwo'):
        tree=store[name][0]
        by_k={}
        for k in (1,2,4,8):
            val,mask=worst_runs(tree.root,k)
            targets=[i for i in range(len(rows)) if mask>>i&1]
            verified=sum(type(x) is list and x[0]==0 for x in tree.cut(targets))
            assert verified==val and (mask & ~(mask<<1)).bit_count()<=k
            by_k[k]=dict(hidden=val,selected=len(targets),run_count=(mask & ~(mask<<1)).bit_count())
        fronts[name]=by_k
    report=dict(raw_records=end,occurrences=len(rows),route_keys=len(names),calendars=len(calendar),
                permitted_range_optimum=exact_height(len(rows)),origins=worst,raw_empty_windows=len(empties),
                admissible_absent_costs=summary,all_complete_windows=actual_ranges,attained_multi_bounds=fronts,matched_workloads=workloads,
                newly_generated_layout_roots_are_replay=case=='large')
    (out/(case+str(end)+'.json')).write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('test','go','sabre','large'))
    p.add_argument('--end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/pascal-ranges-2026-11-22'))
    a=p.parse_args()
    a.out.mkdir(exist_ok=True,parents=True)
    print(json.dumps(test() if a.case=='test' else evaluate(a.case,a.end,a.out),sort_keys=True))
