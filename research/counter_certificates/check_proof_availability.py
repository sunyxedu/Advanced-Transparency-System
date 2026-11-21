"""Compare availability-aware cold paths with every already-verified source and directory pair."""

from itertools import accumulate
from random import Random

from proof_availability import Read,replay


def naive(ts,r,w,ss,dd,ms,md):
    a=list(accumulate(r,initial=0));b=list(accumulate(w,initial=0))
    result=[]
    for t in range(1,len(ts)):
        candidates=[]
        for s in range(t+1):
            if s and (ss[s-1] is None or ss[s-1]>ts[t]) or ms is not None and ts[t]-ts[s]>ms: continue
            for d in range(s+1):
                if d and (dd[d-1] is None or dd[d-1]>ts[t]) or md is not None and ts[t]-ts[d]>md: continue
                candidates.append((a[t]-a[s]+b[s]-b[d],-s,-d))
        if candidates:
            v,s,d=min(candidates);result.append(Read(-s,-d,v))
        else: result.append(None)
    return result


if __name__=="__main__":
    rng=Random(665)
    qty=0
    for n in range(0,22):
        for _ in range(22):
            ts=list(accumulate((rng.randrange(5) for _ in range(n)),initial=0))
            r=[rng.randrange(8) for _ in range(n)];w=[rng.randrange(9) for _ in range(n)]
            def delays():
                return [x+rng.randrange(15) if rng.randrange(5) else None for x in ts[1:]]
            ss,dd=delays(),delays()
            for ms,md in ((None,None),(0,0),(4,8),(None,7),(3,None)):
                assert replay(ts,r,w,ss,dd,max_source_age=ms,max_directory_age=md)==naive(ts,r,w,ss,dd,ms,md)
                qty+=1
    assert replay([0,1,2],[1,1],[20,1],[1,2],[None,None])[-1]==Read(0,0,2)
    print("all-ready-pair oracle comparisons",qty)
