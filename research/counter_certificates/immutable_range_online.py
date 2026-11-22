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
