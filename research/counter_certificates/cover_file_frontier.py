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

def exhaustive():
    from itertools import groupby
    from ct_cold_disclosure import TreeHash
    from cover_digest_store import save
    from snapshot_hash_archive import read
    rows=[b'row'+bytes([i]) for i in range(22)]
    labels=[(i%4,i,TreeHash.leaf(row)) for i,row in enumerate(rows)]
    labels.extend((7,p,TreeHash.leaf(rows[p])) for p in (0,2,8,11,18))
    covers=cv.Material(labels,len(rows))
    rank_tests=key_tests=0
    for limit in (1,2,4,8,32):
        blob=save(covers,limit)
        store=load(blob,rows,sha256(blob).digest(),terminal_size=len(rows))
        for tree in store.layouts:
            worst,actual,total,count=prices(tree)
            rank_max=key_max=key_sum=key_count=0
            for i in range(tree.count):
                for j in range(i+1,tree.count+1):
                    q=[(k,p,p+1,False) for k,p in tree.keys[i:j]]
                    pkt=tree.prove(q,rows,positive_only=True)
                    assert len(read(tree.band,q,pkt))==len(q)
                    rank_max=max(rank_max,tree.hashes)
                    rank_tests+=1
            for date in range(tree.band.first,tree.band.size+1):
                for k,group in groupby(tree.keys,key=lambda pair:pair[0]):
                    positions=[p for _,p in group if p<date]
                    for i,l in enumerate(positions):
                        for h in positions[i:]:
                            q=[(k,l,h+1,False)]
                            pkt=tree.prove(q,rows)
                            assert read(tree.band,q,pkt)==(tuple((p,rows[p]) for p in positions if l<=p<=h),)
                            key_max=max(key_max,tree.hashes)
                            key_sum+=tree.hashes;key_count+=1;key_tests+=1
            assert (rank_max,key_max,key_sum,key_count)==(worst,actual,total,count)
    return dict(independently_verified_rank_queries=rank_tests,independently_verified_key_queries=key_tests)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('end',type=int,nargs='?');p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(exhaustive() if a.case=='test' else run(a)))
