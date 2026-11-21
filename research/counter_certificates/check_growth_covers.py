"""Compare online count-bin retention with the exact minimum full-copy cost of retrospective covers."""

from bisect import bisect_left
from itertools import combinations_with_replacement
import json


def offline(counts, factor):
    chosen=[]
    right=len(counts)-1
    while right>=0:
        chosen.append(right)
        limit=(counts[right]+factor-1)//factor
        right=bisect_left(counts,limit,0,right)-1
    return chosen[::-1]


def dynamic_optimum(counts,factor):
    cost=[0]
    for j,n in enumerate(counts):
        cost.append(n+min(cost[i] for i in range(j+1) if n<=factor*counts[i]))
    return cost[-1]


def main():
    instances=0
    for length in range(1,8):
        for seq in combinations_with_replacement(range(8),length):
            for factor in (2,3,4):
                cuts=offline(seq,factor)
                value=sum(seq[j] for j in cuts)
                assert value==dynamic_optimum(seq,factor)
                assert value*(factor-1)<=seq[-1]*factor
                assert all(any(j>=i and seq[j]<=factor*n for j in cuts) for i,n in enumerate(seq))
                instances+=1
    n=1024
    selected={}
    for i in range(1,n+1):
        selected[i.bit_length()]=i
        assert sum(selected.values())<=3*i
    total=sum(selected.values())
    assert total==3*n-n.bit_length()-1
    dense=list(range(1,n+1))
    return dict(exhaustive_instances=instances,dense_count=n,online_full_copy_weight=total,
                retrospective_minimum=sum(dense[j] for j in offline(dense,2)))


if __name__=='__main__':
    print(json.dumps(main()))
