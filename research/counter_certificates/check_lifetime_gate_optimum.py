"""Enumerate optimal disjoint-set circuits independently in both directions of lifetime incidence matrices."""

from itertools import combinations_with_replacement,product
import json
from pathlib import Path

from lifetime_transpose import Native


def optimum(n):
    """For every family of target subsets return its least number of binary disjoint union operations."""
    possible=[m for m in range(1,1<<n) if m.bit_count()>1]
    ids={m:1<<i for i,m in enumerate(possible)}
    splits={}
    for target in possible:
        pairs=[]
        for left in range(1,target):
            if left & ~target:continue
            right=left^target
            if left<right:pairs.append(ids.get(left,0)|ids.get(right,0))
        splits[target]=pairs
    cap=1<<len(possible);reachable=bytearray(cap);reachable[0]=1
    for bank in range(cap):
        if not reachable[bank]:continue
        for target,bit in ids.items():
            if bank&bit:continue
            if any(need&bank==need for need in splits[target]):reachable[bank|bit]=1
    least=[state.bit_count() if ok else 100 for state,ok in enumerate(reachable)]
    for i in range(len(possible)):
        bit=1<<i
        for state in range(cap):
            if not state&bit:least[state]=min(least[state],least[state|bit])
    def answer(targets):
        mask=0
        for target in targets:mask|=ids.get(target,0)
        return least[mask]
    return answer


def transpose(ranges,n):
    return tuple(sum(1<<i for i,q in enumerate(ranges) if q>>t&1) for t in range(n))


def check():
    table={n:optimum(n) for n in range(1,5)};arbitrary=intervals=aliases=0;gap=0
    for n,m in product(range(1,5),repeat=2):
        # Row order is immaterial to either optimum, including repeated occurrences as distinct variables on reversal.
        choices=range(1,1<<n)
        for a in combinations_with_replacement(choices,m):
            b=transpose(a,n)
            if not all(b):continue
            before=table[n](a);after=table[m](b)
            assert after==before+m-n
            gap=max(gap,abs(after-before));arbitrary+=1
            if len(set(a))<m:aliases+=1
            normalized=[v//(v&-v) for v in a]
            intervals+=all(v&(v+1)==0 for v in normalized)
    # A repeated raw head value can reuse a real root across disjoint lifetimes.
    k=bytes(32);q=bytes([1])*32;x=bytes([2])*32;y=bytes([3])*32;z=bytes([4])*32
    bank=Native()
    live=[bank.merge(bank.leaf(q,z),bank.leaf(k,t)) for t in (x,y,x)]
    assert live[0]==live[2]!=live[1] and len(bank.pairs)==2 and table[3]((3,5,3))==2
    fresh_r=table[3]((1,2,4,7));fresh_j=table[4](transpose((1,2,4,7),3))
    assert (fresh_r,fresh_j)==(2,3)
    return dict(ordered_time_points_up_to=4,lifetimes_up_to=4,arbitrary_matrices_up_to_row_permutation=arbitrary,
                all_interval_matrices=intervals,matrices_with_repeated_target_rows=aliases,largest_reverse_gate_difference=gap,
                reappearing_key_head_actual_optimum=2,distinct_incarnations_optimum=fresh_j)


if __name__=='__main__':
    out=check();root=Path('tmp/lifetime-transpose-2026-11-23');root.mkdir(parents=True,exist_ok=True)
    (root/'minimum-circuits.json').write_text(json.dumps(out,indent=2)+'\n');print(out,flush=True)
