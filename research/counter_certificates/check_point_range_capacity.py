"""Cross-check joint point/range optima by enumerating native shapes and real rank commitments."""

import argparse
import json
from pathlib import Path

from check_binary_batch_optimum import shapes
from check_pascal_range_index import turns as tree_turns
from point_range_capacity import best_budgets,central_slab,drawdown_capacity,max_count,turns


def test():
    pairs=words=0
    for h in range(11):
        for d in range(h+1):
            n=max_count(h,d)
            assert central_slab(h,d)<=n==drawdown_capacity(h,d)<=1<<h
            words+=1<<h
    for n in range(1,11):
        actual=set()
        for tree in shapes(n):
            rows=tree_turns(tree)
            height=max(a+b for a,b in rows)
            limit=max(rows[i][1]+rows[j][0] for i in range(n) for j in range(i,n))
            actual.add((height,limit))
            pairs+=1
        nondominated=sorted((h,t) for h,t in actual if not any((x,y)!=(h,t) and x<=h and y<=t for x,y in actual))
        assert nondominated==best_budgets(n)
    return dict(explicit_popcount_word_steps=words,exhaustive_native_shapes=pairs)


def real(out):
    values={}
    for n in (77,765,18170,1<<12,1<<16,1<<20):
        options=best_budgets(n)
        values[n]=[]
        for h,t in options:
            row=dict(point_height=h,maximum_hidden=t,proved_capacity=max_count(h,t-h),
                     previous_capacity=max_count(h,t-h-1) if t>h else None,constant_weight_slab=central_slab(h,t-h))
            if n<=18170:
                paths=turns(n,h,t-h)
                prior=mx=0
                for i,(a,b) in enumerate(paths):
                    prior=max(prior,b)
                    mx=max(mx,prior+a)
                assert mx==t and max(a+b for a,b in paths)==h
                row['measured_all_ranks']=len(paths)
            values[n].append(row)
    (out/'point-range-frontier.json').write_text(json.dumps(values,sort_keys=True,indent=2)+'\n')
    return {n:[(row['point_height'],row['maximum_hidden']) for row in v] for n,v in values.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('test','measure'))
    p.add_argument('--out',type=Path,default=Path('tmp/pascal-ranges-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(test() if a.action=='test' else real(a.out),sort_keys=True))
