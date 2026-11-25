"""Evaluate the 2016 weighted-finger theorem's numeric right-hand side on sorted genuine batches."""

from collections import Counter
from math import log2


def phase(frames,cap):
    frequency=Counter(i for batch in frames for i in batch)
    if not frequency:
        return dict(touches=0,phase_information_bits=0,reference_cost=0)
    # Unused available slots have total positive weight less than one.
    numerator=[0]
    for i in range(cap):
        numerator.append(numerator[-1]+(frequency[i]*(cap+1) if i in frequency else 1))
    W=numerator[-1]
    G=sum(frequency.values())
    info=sum(f*log2(G/f) for f in frequency.values())-sum(len(b)*log2(len(b)) for b in frames if b)
    total=lower=0
    last=None
    for batch in frames:
        q=sorted(batch)
        lower+=len(q)
        for key in q:
            total+=1
            if last is not None:
                a,b=sorted((key,last))
                L=numerator[b+1]-numerator[a]
                lo=min(frequency[a],frequency[b])*(cap+1)
                total+=log2(L/lo)
            last=key
    assert G==lower
    assert total<=12*G+4*max(0.,info)+8
    return dict(touches=G,phase_information_bits=info,reference_cost=total,registered_slots=cap)


def registered_or_birth_ids(frames,*,known):
    if known:
        keys=sorted({k for f in frames for k,_ in f})
        ids={k:i for i,k in enumerate(keys)}
        batches=[[ids[k] for k,_ in f] for f in frames]
        return [phase(batches,len(keys))] if keys else []
    cap=0
    ids={}
    pieces=[]
    current=[]
    for frame in frames:
        for name,_ in frame:
            if name not in ids:
                ids[name]=len(ids)
        if len(ids)>cap:
            if current and cap:
                pieces.append(phase(current,cap))
            current=[]
            cap=1<<(len(ids)-1).bit_length()
        current.append([ids[k] for k,_ in frame])
    if current and cap:
        pieces.append(phase(current,cap))
    return pieces
