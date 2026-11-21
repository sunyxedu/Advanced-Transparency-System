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


def priced(ts,r,w,ss,dd,js,fs,fd,fj,windows,ms,md):
    a=list(accumulate(r,initial=0));b=list(accumulate(w,initial=0))
    results=[]
    for t,(lo,hi) in enumerate(windows,1):
        possible=[]
        def eligible(i,arr,age):
            return (not i or arr[i-1] is not None and arr[i-1]<=ts[t]) and (age is None or ts[t]-ts[i]<=age)
        for s in range(t+1):
            sx=min(hi,max(lo,s))
            for d in range(s+1):
                dx=min(hi,max(lo,d))
                base=a[hi]-a[sx]+b[sx]-b[dx]
                if eligible(s,ss,ms) and eligible(d,dd,md):
                    possible.append((base+(fs[s-1] if s else 0)+(fd[d-1] if d else 0),-s,-d))
                if s==d and s and eligible(s,js,ms) and eligible(s,js,md):
                    possible.append((base+fj[s-1],-s,-d))
        if possible:
            v,s,d=min(possible);results.append(Read(-s,-d,v))
        else: results.append(None)
    return results


if __name__=="__main__":
    qty=0
    for n in range(1,19):
        for _ in range(24):
            ts=list(accumulate((rng.randrange(4) for _ in range(n)),initial=0))
            r=[rng.randrange(10) for _ in range(n)];w=[rng.randrange(8) for _ in r]
            def schedule():
                return [x+rng.randrange(10) if rng.randrange(4) else None for x in ts[1:]]
            ss,dd,js=schedule(),schedule(),schedule()
            fs,fd,fj=([rng.randrange(25) for _ in r] for _ in range(3))
            windows=[tuple(sorted((rng.randrange(t+1),rng.randrange(t+1)))) for t in range(1,n+1)]
            for ms,md in ((None,None),(4,9),(0,0),(3,None)):
                args=(ts,r,w,ss,dd)
                assert replay(*args,max_source_age=ms,max_directory_age=md,source_fee=fs,directory_fee=fd,
                              joint_ready=js,joint_fee=fj,windows=windows)==priced(*args,js,fs,fd,fj,windows,ms,md)
                qty+=1
    print("historical windows with separate and joint receipt prices",qty)
