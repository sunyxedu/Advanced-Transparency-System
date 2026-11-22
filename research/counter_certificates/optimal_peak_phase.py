"""Minimum native publication hashes over all phase-fixed RFC-peak bracketings with bounded proof excess."""

from dataclasses import dataclass
from functools import lru_cache

from ackermann_peak_log import Band, Layout, Schedule, capacity
from packed_digit_runs import require


def phase_weight(width,a,b,e):
    """Join events in [2^(width-1),2^width) for the older [b,e) and younger [a,b) children."""
    h=width-1
    possible=(1<<(h-a))-(1<<(h-b))
    return possible if e==width else possible-(possible>>(e-b))


def partial_weight(width,a,b,e,last):
    """Same native join tariff through an actual inclusive, potentially non-power-of-two cutoff."""
    def diff(t):
        # Number of integers in [0,t) divisible by 2^a but not by 2^b.
        return ((t+(1<<a)-1)>>a)-((t+(1<<b)-1)>>b)
    excluded=(1<<(b-a))-1
    whole=(1<<(e-a))-(1<<(e-b))-excluded
    def count(t):
        periods,tail=divmod(t,1<<e)
        return periods*whole+max(0,diff(tail)-excluded)
    return count(last+1)-count(1<<(width-1))


class PhaseSchedule(Schedule):
    """Only the chosen O(width) topology survives the scalar-cost/split optimization."""
    def __init__(self,width,rank,price,splits,candidates):
        self.width,self.rank,self.price=width,rank,price
        self.candidates=candidates
        self.bands=[]
        self.parent=[]
        self.at_height=[None]*width
        def emit(a,e,r):
            if e==a+1:
                children=()
            else:
                b=splits[r][a][e]
                children=emit(a,b,r),emit(b,e,r-1)
            i=len(self.bands)
            self.bands.append(Band(a,e,children,(1<<e)-(1<<a)))
            self.parent.append(None)
            if not children:
                self.at_height[a]=i
            for child in children:
                self.parent[child]=i
            return i
        self.root=emit(0,width,min(rank,width-1))

    def through(self,last):
        """Native nonperfect joins this particular public schedule actually pays in its last partial phase."""
        require(type(last) is int and last.bit_length()==self.width,"cutoff lies outside the selected phase")
        return sum(partial_weight(self.width,p.start,self.bands[p.children[1]].start,p.end,last)
                   for p in self.bands if p.children)


def compile_phase(width,rank,*,through=None):
    """Minimum-work ordered skeleton, ties broken by the smallest split in ascending height order."""
    require(type(width) is int and 1<=width<=64 and type(rank) is int and rank>0,"invalid native phase bounds")
    require(through is None or (type(through) is int and through.bit_length()==width),
            "partial-phase cutoff outside this published bit length")
    matrix=lambda:[[None]*(width+1) for _ in range(width)]
    older=matrix()
    for a in range(width):
        older[a][a+1]=0
    splits=[None]
    candidates=0
    for r in range(1,min(rank,width-1)+1):
        current=matrix()
        split=matrix()
        for a in range(width):
            current[a][a+1]=0
        for length in range(2,width+1):
            for a in range(width-length+1):
                e=a+length
                best=None
                for b in range(a+1,e):
                    candidates+=1
                    if older[b][e] is None:
                        continue
                    tariff=(phase_weight(width,a,b,e) if through is None else partial_weight(width,a,b,e,through))
                    score=current[a][b]+older[b][e]+tariff
                    if best is None or score<best:
                        best,split[a][e]=score,b
                current[a][e]=best
        splits.append(split)
        older=current
    return PhaseSchedule(width,rank,older[0][width],splits,candidates)


@dataclass(frozen=True)
class BoundedLayout:
    rank:int

    def __post_init__(self):
        require(type(self.rank) is int and self.rank>=1,"invalid fixed left-turn budget")

    @lru_cache(maxsize=8)
    def schedule(self,width):
        return compile_phase(width,self.rank)

    assemble=Layout.assemble
    tree=Layout.tree


@dataclass(frozen=True)
class OptimalLayout(Layout):
    budget:int=24
    minimum_rank:int=3

    @lru_cache(maxsize=8)
    def schedule(self,width):
        require(type(width) is int and 1<=width<=64,"raw size outside the existing 64-bit log ABI")
        rank=self.minimum_rank
        while capacity(rank,self.budget,width)<width:
            rank+=1
        return compile_phase(width,rank)
