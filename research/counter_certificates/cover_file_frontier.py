"""Count old-keyed-query regeneration over every admissible nonempty output interval and raw prefix."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_sorted_edit_edges import config
from check_extended_source_queries import questions
from alphabetic_source import compact_claim
from cover_digest_store import load
import covering_history as cv
import external_prefix_caps as caps
from pascal_range_index import optimal_split,exact_height
import shared_window_codec as codec
import check_shared_window_service as original


def prices(tree):
    n=tree.count
    if not n:
        return (0,0,0,0)
    amounts={}
    limits=(exact_height(n),)*3
    def cold(i,size,bounds):
        if size==1:
            return 0
        m,a,b=optimal_split(*bounds,size)
        left=cold(i,m,a);right=cold(i+m,size-m,b)
        amounts[i,size]=(left,right)
        return 0 if (i,size) in tree.lookup else left+right+1
    cold(0,n,limits)
    weights=[]
    def walk(i,size,bounds,left,right):
        if size==1:
            weights.append((left,right));return
        m,a,b=optimal_split(*bounds,size)
        l,r=amounts[i,size]
        walk(i,m,a,left+r,right);walk(i+m,size-m,b,left,right+l)
    walk(0,n,limits,0,0)
    worst=0;previous=0
    for left,right in weights:
        previous=max(previous,right);worst=max(worst,previous+left)
    total=count=actual=0;start=0
    while start<n:
        k=tree.keys[start][0]
        end=start;summed=maximum=0
        while end<n and tree.keys[end][0]==k:
            _,p=tree.keys[end]
            freq=tree.band.size-max(tree.band.first,p+1)+1
            assert freq>0
            prior=weights[max(0,end-1)][1]
            maximum=max(maximum,prior);summed+=prior
            end+=1
            following=weights[min(n-1,end)][0]
            total+=freq*(summed+(end-start)*following)
            count+=freq*(end-start)
            actual=max(actual,maximum+following)
        start=end
    return worst,actual,total,count


def run(a):
    s,m,old=config(a)
    paths=a.root/'cover-files'
    result={}
    for threshold in (1,4,8,16,32,128,1<<30):
        data=(paths/(a.case+'-b'+str(threshold)+'.archive')).read_bytes()
        store=load(data,s.raw,sha256(data).digest(),terminal_size=a.end)
        stats=[prices(t) for t in store.layouts]
        cost=dict(file_bytes=len(data),all_ranks_worst=max(row[0] for row in stats),
                    legal_nonempty_keyed_worst=max(row[1] for row in stats),total_keyed_joins=sum(row[2] for row in stats),
                    all_old_key_window_pairs=sum(row[3] for row in stats),certificate={})
        assert cost['all_ranks_worst']<=2*(threshold-1)
        if a.case!='large':
            d=a.root/a.case/str(a.end)/'cover-existing'
            j=json.loads((d/'job.json').read_bytes())
            for kind in ('ordinary','grouped'):
                q=questions(s,kind,False);prior=compact_claim(kind,s.sources[kind],q)
                ctx=caps.encode([(d/'receipt').read_bytes(),prior,s.signature])
                auth=cv.open_source(kind,s.trust,j['image'],bytes.fromhex(j['base_image']),s.images[kind],s.host,s.notes,q,ctx)
                assert auth[2]==store.catalogue.root()
                packet,_=codec.encode(cv.build(s,m,store,kind,q))
                received=cv.read(kind,auth,q,codec.decode(packet))
                assert list(received)==list(original.wanted(s,q))
                cost['certificate'][kind]=sha256(packet).hexdigest()
        result[threshold]=cost
    for kind in ('ordinary','grouped'):
        assert len({v['certificate'].get(kind) for v in result.values()})==1
    (paths/(a.case+'-frontier.json')).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return {k:v['all_ranks_worst'] for k,v in result.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('end',type=int);p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    print(json.dumps(run(p.parse_args())))
