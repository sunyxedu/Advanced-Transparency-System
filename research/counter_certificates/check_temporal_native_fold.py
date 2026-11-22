"""Check sparse temporal folds against untouched native roots and every way of pinning small issuance calendars."""

import argparse,json
from flat_sorted_source import stored_frame
from shared_window_service import release
from temporal_native_fold import collect,finish_rows


def check(s,source,epochs,groups,counts):
    selected=[counts[e] for e in epochs]
    all_rows=[]
    roots,births,cost=collect(sorted(groups),epochs,selected,s.trust.rules(),all_rows.append)
    ordered=sorted(all_rows,key=lambda v:v.ordinal)
    grouped,extra=finish_rows(ordered,selected,s.trust.rules(),births)
    assert roots==[release('ordinary',s.views['ordinary'][e])[2] for e in epochs]
    assert grouped==[release('grouped',s.views['grouped'][e])[2] for e in epochs]
    return dict(**cost,**extra,epochs=epochs)


def sample(case,end):
    from check_shared_native_histories import obtain
    s=obtain(case,end);rows=[];counts=[0]
    for i,(a,b) in enumerate(zip(s.views['ordinary'],s.views['ordinary'][1:]),1):
        _,groups=stored_frame(s,i-1,a.size,b.size,rows=True)
        rows.extend((k,i,counts[-1]+j,node.ref) for j,(k,node) in enumerate(groups))
        counts.append(len(rows))
    result=[]
    epochs=len(counts)-1
    for mask in range(1,1<<epochs):
        use=[j+1 for j in range(epochs) if (1<<j)&mask];last=counts[use[-1]]
        result.append(check(s,None,use,rows[:last],counts))
    return dict(sets=len(result),all=result[-1],one=result[(1<<(epochs-1))-1])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('end',type=int)
    a=p.parse_args();print(json.dumps(sample(a.case,a.end)))
