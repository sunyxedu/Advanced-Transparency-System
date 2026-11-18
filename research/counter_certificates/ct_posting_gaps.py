"""Exact RFC raw multiproof sizes for chronological posting windows and online suffix retention."""

from packed_digit_runs import require
from vindex_history import uint


def dyadic_gap(first, stop):
    require(uint(first) and uint(stop) and first<=stop,'invalid ordinal gap')
    width=stop-first
    if not width:
        return 0
    if width & (width-1)==0 and first%width==0:
        return 1
    high=(first^(stop-1)).bit_length()-1
    middle=(first>>(high+1)<<(high+1))+(1<<high)
    return (middle-first).bit_count()+(stop-middle).bit_count()


def right_siblings(position, size):
    require(uint(position) and uint(size) and position<size,'invalid inclusion position')
    height=(position^size).bit_length()-1
    low=(1<<height)-1
    return height-(position&low).bit_count()+int(bool(size&low))


def raw_siblings(positions, size):
    if not positions:
        return 0
    require(positions[0]>=0 and positions[-1]<size,'open positions outside original pin')
    internal=sum(dyadic_gap(p+1,q) for p,q in zip(positions,positions[1:]))
    return positions[0].bit_count()+internal+right_siblings(positions[-1],size)


def largest_excess(positions, horizon, factor):
    """Maximum S-factor*u over all historical nonempty windows, plus an attaining rank interval."""
    require(uint(factor) and uint(horizon),'invalid historical budget')
    if not positions:
        return None
    gaps=0
    best=left_best=None
    for j,p in enumerate(positions):
        if j:
            gaps+=dyadic_gap(positions[j-1]+1,p)
        left=(p.bit_count()-gaps+factor*j,j)
        if left_best is None or left[0]>left_best[0]:
            left_best=left
        cost=left_best[0]+gaps+right_siblings(p,horizon)-factor*(j+1)
        if best is None or cost>best[0]:
            best=(cost,left_best[1],j+1)
    return best


class SuffixRule:
    """First occurrence whose preceding internal gaps exceed the prefix's window guarantee."""

    def __init__(self, factor, allowance):
        require(uint(factor) and uint(allowance),'invalid internal gap budget')
        self.factor,self.allowance=factor,allowance
        self.previous=None
        self.count=self.debt=self.last_gap=0
        self.first_retained=None

    def append(self, position):
        require(uint(position) and (self.previous is None or self.previous<position),'posting order')
        promoted=False
        self.last_gap=0 if self.previous is None else dyadic_gap(self.previous+1,position)
        if self.previous is not None and self.first_retained is None:
            self.debt=max(0,self.debt+self.last_gap-self.factor)
            if self.debt>self.allowance:
                self.first_retained=self.count
                promoted=True
        self.count+=1
        self.previous=position
        return promoted
