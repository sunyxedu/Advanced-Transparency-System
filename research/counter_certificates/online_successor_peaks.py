"""Issue each original chronological root while retaining just the scheduled historical suffix intermediates."""

from math import comb
from ct_cold_disclosure import TreeHash
from historical_successor_peaks import HistoricalPaths,schedule


def dense_calendar(h,k,t):
    if not 0<=k<=h or t<0:
        raise ValueError('invalid dyadic history parameters')
    total = 0
    for high in range(h-k+1):
        for low in range(k+1):
            needed = min(high,max(0,high+low-t-2))
            total += comb(h-k,high)*comb(k,low)*((needed+t)//(t+1))
    return total


class Publisher:
    def __init__(self, leaf, *, extra, suffix_joins, perfect_width, planner=schedule):
        if perfect_width<2 or perfect_width&(perfect_width-1):
            raise ValueError('expected a dyadic perfect cutoff of at least two')
        self.leaf = leaf
        self.extra = extra
        self.suffix_joins = suffix_joins
        self.width = perfect_width
        self.planner = planner
        self.count = self.perfect_joins = self.fold_joins = self.fresh = 0
        self.peaks = []
        self.perfect = {}
        self.suffixes = {}
        self.heads = {}

    def append(self,h):
        a,w = self.count,1
        while self.peaks and self.peaks[-1][1]==w:
            a,_,left = self.peaks.pop()
            h = TreeHash.join(left,h)
            w *= 2
            self.perfect_joins += 1
            if w>=self.width:
                self.perfect[a,w] = h
        self.peaks.append((a,w,h))
        self.count += 1

    def issue(self):
        n = self.count
        if n not in self.heads:
            sites = set(self.planner(n,self.extra,self.suffix_joins).sites)
            v = TreeHash.empty if not self.peaks else self.peaks[-1][2]
            for depth,(_,_,left) in enumerate(reversed(self.peaks[:-1]),1):
                v = TreeHash.join(left,v)
                self.fold_joins += 1
                if depth in sites:
                    self.suffixes[n,depth] = v
            self.heads[n] = v
        return self.heads[n]

    def _perfect(self,a,w):
        if not (w>0 and not w&(w-1) and a%w==0 and a+w<=self.count):
            raise ValueError('request for a nonperfect native component')
        if w>=self.width:
            return self.perfect[a,w]
        if w==1:
            return self.leaf(a)
        self.fresh += 1
        return TreeHash.join(self._perfect(a,w//2),self._perfect(a+w//2,w//2))

    def reader(self,planner=None):
        data = b''.join(self.suffixes[k] for k in sorted(self.suffixes))
        return HistoricalPaths(self.heads,self.extra,self.suffix_joins,self._perfect,saved=data,
                               planner=self.planner if planner is None else planner)

    def join_bound(self):
        return 2*(self.width-1-(self.width.bit_length()-1))+self.suffix_joins
