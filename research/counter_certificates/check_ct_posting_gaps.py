"""Exhaust raw port sizes and the first necessary retention rank against explicit RFC tree traversals."""

from itertools import combinations
import json
from random import Random

from ct_cold_disclosure import visit
from ct_posting_gaps import SuffixRule, dyadic_gap, largest_excess, raw_siblings, right_siblings


def explicit(n, rows):
    if not rows:
        return 0
    result=[]
    visit(n,[(p,p+1) for p in rows],lambda s,k:result.append((s,k)),lambda _:None,lambda a,b:None)
    return len(result)


def check():
    subsets=windows=decisions=0
    for n in range(1,12):
        for u in range(1,n+1):
            for rows in combinations(range(n),u):
                assert raw_siblings(rows,n)==explicit(n,rows)
                subsets+=1
                cuts=[(i,j,explicit(n,rows[i:j])) for j in range(1,u+1) for i in range(j)]
                for i,j,c in cuts:
                    assert raw_siblings(rows[i:j],n)==c
                windows+=len(cuts)
                for factor,allowance in ((0,0),(1,2),(2,3)):
                    expected=max(c-factor*(j-i) for i,j,c in cuts)
                    got,i,j=largest_excess(rows,n,factor)
                    assert got==expected==explicit(n,rows[i:j])-factor*(j-i)
                    rule=SuffixRule(factor,allowance)
                    for end,p in enumerate(rows,1):
                        rule.append(p)
                        bad=any(raw_siblings(rows[a:b],n)-rows[a].bit_count()-right_siblings(rows[b-1],n)
                                > factor*(b-a-1)+allowance for b in range(2,end+1) for a in range(b-1))
                        assert bad==(rule.first_retained is not None)
                    decisions+=1
    rng=Random(511)
    for _ in range(2500):
        n=rng.randint(1,1<<60)
        rows=sorted(set(rng.randrange(n) for _ in range(20)))
        assert explicit(n,rows)==raw_siblings(rows,n)
        p=rng.choice(rows)
        assert right_siblings(p,p+1)<=right_siblings(p,n)
    return dict(subsets=subsets,windows=windows,thresholds=decisions,large_cases=2500)


if __name__=='__main__':
    print(json.dumps(check(),sort_keys=True))
