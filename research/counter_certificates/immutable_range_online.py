"""Price a future-blind bounded Bigtable compactor on the immutable normalized-range source ABI."""

from immutable_range_ledger import blocks
from prefix_compaction_cost import BalancedRentOrBuy


def frame_weight(frame):
    """This additive input depends only on the currently issued normalized frame."""
    size=sum(73 if n==1 else 89 for _,n in frame.groups)
    return 3*len(frame.groups)+blocks(12+size)+3


def online_parents(frames, limit):
    schedule=BalancedRentOrBuy(limit)
    for frame in frames:
        parent,_=schedule.append(frame_weight(frame))
        yield parent


class Additive:
    """An interval oracle backed only by the per-frame native lower/upper comparison mass."""

    def __init__(self,tariff):
        self.epochs=tariff.epochs
        self.fixed=tariff.fixed

    def interval(self,a,b):
        return self.fixed[b]-self.fixed[a]


def native_online_parents(frames, limit):
    """Figure 9 of Mathieu et al. (2024) for the subadditive cost ARclaim1 + four blocks.

    The active phase origins are increasing. A newly seen occurrence contributes
    a new distinct key to exactly the suffix whose origins cover its predecessor.
    """
    from bisect import bisect_left

    if type(limit) is not int or limit<1:
        raise ValueError("positive permitted cover width required")
    origins=[0]*limit
    mass=[0]*limit
    distinct=[0]*limit
    rent=[0]*limit
    last={}
    for t,f in enumerate(frames,1):
        increments=[0]*(limit+1)
        for key,_ in f.groups:
            start=bisect_left(origins,last.get(key,0))
            increments[start]+=1
            last[key]=t
        q=0
        weight=frame_weight(f)
        charges=[]
        for j in range(limit):
            q+=increments[j]
            mass[j]+=weight
            distinct[j]+=q
            charges.append(mass[j]+3*distinct[j]+6*(distinct[j]==0)+(origins[j]==0))
        parent,chosen=origins[-1],charges[-1]
        reset=limit
        for j in range(limit-2,-1,-1):
            rent[j]+=chosen
            if rent[j]>(limit-j-1)*charges[j]:
                parent,chosen=origins[j],charges[j]
                rent[j]=0
                reset=j+1
        for j in range(reset,limit):
            origins[j],mass[j],distinct[j],rent[j]=t,0,0,0
        yield parent
