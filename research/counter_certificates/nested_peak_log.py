"""Publish ordered RFC peak groups with locally right-associated inner bands and a cached left outer fold."""

from dataclasses import dataclass
from functools import cached_property
from itertools import groupby

from banded_peak_log import Log, folded, shape
from packed_digit_runs import require


def power_capped(exponent, limit):
    """Return min(2**exponent, limit) without constructing a value larger than limit."""
    return limit if exponent >= (limit-1).bit_length() else 1 << exponent


def tower_capped(height, limit):
    require(type(height) is int and height>=0 and type(limit) is int and limit>0,'invalid saturated power tower')
    value=1
    while height and value<limit:
        value=power_capped(value,limit)
        height-=1
    return value


def band_starts(limit, *, outer):
    """Bound a theoretical height horizon before exponentiation. The first four heights form one band."""
    require(type(limit) is int and limit>0,'invalid native height horizon')
    starts=[0]
    a=4
    while a<limit:
        starts.append(a)
        room=limit-a
        step=power_capped(a//2,room)
        if outer:
            step=tower_capped(max(2,step),room)
        a+=step
    return tuple(starts)


def divisions(limit):
    """Outer and inner subband starts, in absolute peak heights, at any finite height horizon."""
    outer=band_starts(limit,outer=True)
    return tuple(tuple(a+b for b in band_starts(last-a,outer=False))
                 for a,last in zip(outer,(*outer[1:],limit),strict=True))


@dataclass(frozen=True)
class NestedLayout:
    """Each tuple begins one outer band and lists the absolute lower height of each inner band."""
    bands: tuple

    def __post_init__(self):
        require(type(self.bands) is tuple and self.bands and all(type(b) is tuple and b for b in self.bands),
                'missing public nested peak bands')
        starts=[h for band in self.bands for h in band]
        require(starts[0]==0 and all(type(h) is int and 0<=h<64 for h in starts)
                and all(a<b for a,b in zip(starts,starts[1:])),'invalid 64-bit peak partition')

    @classmethod
    def growing(cls):
        return cls(divisions(64))

    @cached_property
    def addresses(self):
        result=[]
        for i,band in enumerate(self.bands):
            upper=self.bands[i+1][0] if i+1<len(self.bands) else 64
            for j,(start,stop) in enumerate(zip(band,(*band[1:],upper),strict=True)):
                result.extend([(i,j,stop)]*(stop-start))
        return tuple(result)

    def assemble(self, peaks, join):
        levels=((self.addresses[width.bit_length()-1],value) for width,value in peaks)
        outer=[]
        for _,group in groupby(levels,lambda entry:entry[0][0]):
            local=[]
            for _,subgroup in groupby(group,lambda entry:entry[0][1]):
                local.append(folded([value for _,value in subgroup],join))
            outer.append(folded(local,join))
        return folded(outer,join,forward=True)

    def tree(self, size):
        return shape(self,size)


class NestedLog(Log):
    """Retain exactly the same native perfect subtree archive used by the one-level historical reader."""
    def append(self,raw):
        require(type(raw) is bytes and self.tree.count<(1<<64)-1,'invalid record or log size')
        self.tree.append_leaf(self.domain.leaf(raw))
        size=self.tree.count
        height=(size&-size).bit_length()-1
        outer,inner,stop=self.layout.addresses[height]
        while len(self.groups)<=outer:
            self.groups.append([])
            self.prefixes.append(None)
        # This binary carry cleared every lower height, including all completed lower bands.
        for j in range(outer):
            self.groups[j]=[]
        groups=self.groups[outer]
        if len(groups)<=inner:
            groups.extend([None]*(inner+1-len(groups)))
        for j in range(inner):
            groups[j]=None
        active=[v for v in reversed(self.tree.peaks[height:stop]) if v is not None]
        groups[inner]=folded(active,self.domain.join)
        root=folded([v for v in reversed(groups) if v is not None],self.domain.join)
        older=self.prefixes[outer+1] if outer+1<len(self.prefixes) else None
        self.root=root if older is None else self.domain.join(older,root)
        for j in range(outer+1):
            self.prefixes[j]=self.root
        return self.root
