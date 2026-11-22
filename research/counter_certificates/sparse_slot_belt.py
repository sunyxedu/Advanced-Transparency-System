"""Maintain indivisible source groups using only nonempty virtual peaks and a reversible skew-binary bag."""

from dataclasses import dataclass

import nested_postings as posting
from packed_digit_runs import require


_EMPTY=object()


@dataclass(frozen=True,slots=True)
class SkewBlock:
    previous: object
    rank: int
    value: object
    aggregate: object


class SlotBelt:
    """The application authenticates group order and height. Canonical CPCARRY1 descriptors imply their height."""
    def __init__(self,join=posting.Node.branch):
        self.join=join
        self.groups=self.virtual=0
        self.pushes=self.pops=self.carries=self.bag_joins=0
        self.frontier=[]
        self.bag=None

    @property
    def root(self):
        return None if self.bag is None else self.bag.aggregate

    def _bag_join(self,a,b):
        self.bag_joins+=1
        return self.join(a,b)

    def _push_peak(self,height,value):
        previous=self.bag
        self.frontier.append((height,value,previous))
        size_rank=0
        if previous is not None and previous.previous is not None and previous.rank==previous.previous.rank:
            # The two youngest blocks and the new item have size 2^(rank+2)-1.
            older=previous.previous
            value=self._bag_join(older.value,self._bag_join(previous.value,value))
            size_rank=previous.rank+1
            previous=older.previous
        aggregate=value if previous is None else self._bag_join(previous.aggregate,value)
        self.bag=SkewBlock(previous,size_rank,value,aggregate)
        self.pushes+=1

    def _fold_younger(self,stop,suffix):
        while self.frontier and self.frontier[-1][0]<stop:
            _,older,self.bag=self.frontier.pop()
            self.pops+=1
            if suffix is _EMPTY:
                suffix=older
            else:
                self.carries+=1
                suffix=self.join(older,suffix)
        return suffix

    def _block(self,start,width,value):
        end=start+width
        height=(end&-end).bit_length()-1
        value=self._fold_younger(height,value)
        if value is not _EMPTY:
            self._push_peak(height,value)
        return end

    def append(self,height,value):
        require(type(height) is int and height>=0,"invalid authenticated source group height")
        width=1<<height
        start=self.virtual
        if start%width:
            # Pad the last partial width-sized slot, absorbing only physically occupied peaks.
            partial=self._fold_younger(height,_EMPTY)
            start=self._block(start-(start%width),width,partial)
        self.virtual=self._block(start,width,value)
        self.groups+=1
        return self.root

    def append_original(self,group):
        require(isinstance(group,posting.Node) and (self.root is None or self.root.ref.last<group.ref.first),
                "group overlaps an earlier original occurrence")
        group.ref.encode()
        return self.append((group.ref.count-1).bit_length(),group)
