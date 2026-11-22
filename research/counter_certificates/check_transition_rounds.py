"""Exact adaptive-batch decision trees for a sequence of opaque deterministic source transitions."""

import argparse
from functools import cache
from itertools import combinations,product
import json


def work(states,steps,rounds):
    if states<2 or not 1<=rounds<=steps:
        raise ValueError("expected at least two states and 1 <= rounds <= steps")
    return rounds+states*(steps-rounds)


def with_cache(states,counts,rounds):
    """After stripping a known true prefix, the first true entry is absent from its cache."""
    work(states,len(counts),rounds)
    if any(not 0<=c<=states for c in counts) or counts[0]>=states:
        raise ValueError("invalid cached domain")
    unpaid=[states-c for c in counts[1:]]
    # Every non-frontier layer must be completely covered. A chosen serial layer costs at most one call.
    saving=sorted((max(0,missing-1) for missing in unpaid),reverse=True)
    return 1+sum(unpaid)-sum(saving[:rounds-1])


def minimax(states,steps):
    """Enumerate all permitted oracle fillings and all query sets; values denote the true minimum."""
    count=steps*states
    infinity=count+1
    assignments=tuple(product(range(states),repeat=count))
    by_answer=[0]*states
    by_entry=[[0]*states for _ in range(count)]
    for number,cells in enumerate(assignments):
        bit=1<<number
        head=0
        for i in range(steps):
            head=cells[i*states+head]
        by_answer[head]|=bit
        for i,v in enumerate(cells):
            by_entry[i][v]|=bit

    @cache
    def essential(mask):
        # A single-round decision tree must read exactly the still-influential coordinates.
        # Domains at any reachable state are Cartesian because each query reveals one cell.
        result=[]
        for cell in range(count):
            stride=states**(count-cell-1)
            for lo,hi in combinations(range(states),2):
                low=mask & by_entry[cell][lo]
                if (not low or not mask & by_entry[cell][hi]):
                    continue
                shift=(hi-lo)*stride
                if any((low & a)<<shift & mask & ~a for a in by_answer):
                    result.append(cell)
                    break
        return tuple(result)

    @cache
    def optimal(mask,rounds):
        if any(mask & ~a==0 for a in by_answer):
            return 0
        if not rounds:
            return infinity
        relevant=essential(mask)
        if rounds==1:
            return len(relevant)
        best=len(relevant)
        # Irrelevant independent coordinates cannot improve a deterministic worst-case decision.
        for size in range(1,best):
            if size>=best:
                break
            for group in combinations(relevant,size):
                blocks=[mask]
                for i in group:
                    blocks=[part & reply for part in blocks for reply in by_entry[i] if part & reply]
                worst=0
                for part in blocks:
                    worst=max(worst,optimal(part,rounds-1))
                    if size+worst>=best:
                        break
                best=min(best,size+worst)
        return best

    all_maps=(1<<len(assignments))-1
    answers=[optimal(all_maps,r) for r in range(1,steps+1)]
    assert answers==[work(states,steps,r) for r in range(1,steps+1)]
    shapes=0
    # Identity responses for the cached cells give the adversary's worst permissible prior transcript.
    for shape in range(0,1<<count,2):
        mask=all_maps; counts=[0]*steps
        for i in range(count):
            if shape>>i&1:
                mask&=by_entry[i][i%states]
                counts[i//states]+=1
        for rounds in range(1,steps+1):
            assert optimal(mask,rounds)==with_cache(states,counts,rounds)
        shapes+=1
    return dict(states=states,steps=steps,possible_sources=len(assignments),minimum_work=answers,
                cached_domain_patterns=shapes,dynamic_states=optimal.cache_info().currsize)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cases",nargs="*",default=["2,1","2,2","2,3","2,4","3,2"])
    a=p.parse_args()
    print(json.dumps([minimax(*map(int,item.split(","))) for item in a.cases],sort_keys=True))
