"""Exact direct-hash caching for RFC consistency proofs at arbitrary original publication sizes."""

from bisect import bisect_right
from fractions import Fraction

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rfc_catalog_query import consistency_path
from rfc_disk_paths import trailing
from vindex_history import uint


def fresh_limit(factor, length, allowance):
    return factor.numerator*length//factor.denominator + allowance


def all_depths(peaks, factor, allowance):
    """Sorted depths to retain when any earlier prefix may be queried."""
    terminal = peaks-1
    first = 1
    anchors = []
    while first < terminal:
        length = 1 if first == 1 else first+1
        end = first + fresh_limit(factor,length,allowance)
        if end >= terminal:
            break
        anchors.append(end)
        first = end+1
    return tuple(anchors)


class PublishedCuts:
    def __init__(self):
        self.sizes = []
        self.adjusted = []
        self.maxima = []

    def add(self, size):
        require(uint(size) and size and (not self.sizes or self.sizes[-1] < size), 'nonincreasing publication')
        self.sizes.append(size)
        value = trailing(size)
        adjusted = value-int(size & (size-1) != 0)
        self.adjusted.append(max(self.adjusted[-1], adjusted) if self.adjusted else adjusted)
        count = len(self.sizes)
        for level in range(trailing(count)+1):
            if level == len(self.maxima):
                self.maxima.append([])
            if level:
                a, b = self.maxima[level-1][-2:]
                value = max(a,b)
            self.maxima[level].append(value)

    def maximum(self, left, right):
        """Maximum trailing-zero count on a nonempty half-open interval of publication ranks."""
        value, level = 0, 0
        while left < right:
            if left & 1:
                value = max(value, self.maxima[level][left])
                left += 1
            if right & 1:
                right -= 1
                value = max(value, self.maxima[level][right])
            left >>= 1
            right >>= 1
            level += 1
        return value

    def demands(self, size):
        terminal = size.bit_count()-1
        start, left, remaining = 0, 0, size
        for depth in range(1, terminal):
            height = remaining.bit_length()-1
            width = 1 << height
            right = bisect_right(self.sizes, start+width, lo=left)
            if right > left:
                if depth == 1:
                    length = 1+height-self.adjusted[right-1]
                else:
                    length = depth+height+1-min(height,self.maximum(left,right))
                yield depth, length
            start += width
            remaining -= width
            left = right


def calendar_depths(peaks, demands, factor, allowance):
    terminal = peaks-1
    intervals = sorted((j+fresh_limit(factor,length,allowance), j) for j,length in demands
                       if j+fresh_limit(factor,length,allowance) < terminal)
    anchors = []
    for end, start in intervals:
        if not anchors or anchors[-1] < start:
            anchors.append(end)
    return tuple(anchors)


def weighted_depths(peaks, demands, weights, factor, allowance):
    """Minimize weighted fresh joins at the exact minimum digest count and preparation budget."""
    demands = tuple(demands)
    optimum = calendar_depths(peaks, demands, factor, allowance)
    require(type(weights) is dict and all(type(j) is int and 1 <= j < peaks-1
            and type(w) is int and w >= 0 for j,w in weights.items()), 'invalid demand weights')
    if len(optimum) < 2 or not any(weights.values()):
        return optimum
    last = peaks-1
    limit = [last]*(last+1)
    for j,q in demands:
        limit[j-1] = min(limit[j-1], j+fresh_limit(factor,q,allowance))
    for p in reversed(range(last)):
        limit[p] = min(limit[p],limit[p+1])
    mass, moment = [0], [0]
    for j in range(1,last+1):
        w = weights.get(j,0)
        mass.append(mass[-1]+w)
        moment.append(moment[-1]+j*w)
    def cost(p,t):
        return t*(mass[t]-mass[p])-(moment[t]-moment[p])
    first = optimum[0]
    states = {first:cost(0,first)}
    parents = []
    for _ in optimum[1:]:
        next_states, parent = {}, {}
        for p,previous in states.items():
            for t in range(p+1,min(last-1,limit[p])+1):
                total = previous+cost(p,t)
                if t not in next_states or total < next_states[t]:
                    next_states[t], parent[t] = total, p
        states = next_states
        parents.append(parent)
    _, tail = min((previous+cost(p,last),p) for p,previous in states.items() if limit[p]>=last)
    result = [tail]
    for parent in reversed(parents):
        tail = parent[tail]
        result.append(tail)
    return tuple(reversed(result))


class SuffixCache:
    """Perfect subtree digests are stored separately. The calendar restricts the guaranteed hash budget."""

    def __init__(self, factor, allowance=0, *, published_only=False, weights=None):
        require(type(factor) in (int,Fraction) and factor>=0 and uint(allowance) and type(published_only) is bool, 'invalid digest budget')
        self.factor, self.allowance = factor, allowance
        self.calendar = PublishedCuts() if published_only else None
        require(weights is None or (type(weights) is dict and all(uint(s) and s <= 64 and type(row) is dict
                for s,row in weights.items())), 'invalid weights by peak count')
        self.weights = {s:row.copy() for s,row in (weights or {}).items()}
        self.plans = {}
        self.rows = {}
        self.last = self.hashes = self.stored = 0
        self.last_root = self.last_peak_snapshot = None

    def publish(self, size, peaks, *, checkpoint=False):
        """A publisher requests the canonical root; a mirror stops at the first required anchor."""
        require(type(checkpoint) is bool and uint(size), 'invalid publication')
        if not size:
            require(not peaks and not self.last, 'invalid genesis')
            return TreeHash.empty if checkpoint else None
        require(size>=self.last and len(peaks)==size.bit_count(), 'incorrect current peak count or order')
        if size==self.last and self.last_peak_snapshot is not None:
            require(tuple(peaks)==self.last_peak_snapshot, 'conflicting repeated publication')
            return self.last_root if checkpoint else None
        repeated = size==self.last
        s = len(peaks)
        if repeated:
            depths = tuple(t for t,_ in self.rows[size])
        elif self.calendar is None and s in self.plans:
            depths = self.plans[s]
        elif self.calendar is None and s not in self.weights:
            depths = all_depths(s, self.factor, self.allowance)
        else:
            demands = (self.calendar.demands(size) if self.calendar is not None else
                       ((j, 1 if j == 1 else j+1) for j in range(1,s-1)))
            depths = weighted_depths(s, demands, self.weights.get(s,{}), self.factor, self.allowance)
        if self.calendar is None:
            self.plans[s] = depths
        row = []
        needed = set(depths)
        stop = 0 if checkpoint else (depths[0] if depths else s-1)
        node = peaks[-1]
        for j in range(s-2,stop-1,-1):
            node = TreeHash.join(peaks[j],node)
            if j in needed:
                row.append((j,node))
        self.hashes += s-1-stop
        row.reverse()
        if repeated:
            require(self.rows[size]==tuple(row), 'conflicting repeated cache row')
        else:
            self.rows[size] = tuple(row)
            self.stored += len(row)
            if self.calendar is not None:
                self.calendar.add(size)
            self.last = size
        self.last_root = node if checkpoint else None
        self.last_peak_snapshot = tuple(peaks) if checkpoint else None
        return self.last_root

    def cut(self, size, perfect):
        require(uint(size) and (not size or size in self.rows), 'unpublished cache endpoint')
        return CachedCut(size, self.rows.get(size,()), perfect)


class CachedCut:
    def __init__(self, size, anchors, perfect):
        self.n, self.anchors, self.perfect = size, anchors, perfect
        self.fresh = 0

    def subroot(self, start, width):
        if width & (width-1) == 0:
            return self.perfect(start,width)
        require(start+width == self.n, 'nonperfect internal range must be an endpoint suffix')
        depth = self.n.bit_count()-width.bit_count()
        target, node = next(((t, item) for t,item in self.anchors if t >= depth),
                            (self.n.bit_count()-1, None))
        left = []
        for _ in range(depth,target):
            length = 1 << (width.bit_length()-1)
            left.append(self.perfect(start,length))
            start += length
            width -= length
        if node is None:
            node = self.perfect(start,width)
        for peak in reversed(left):
            node = TreeHash.join(peak,node)
        self.fresh += len(left)
        return node

    def consistency(self, old):
        self.fresh = 0
        return consistency_path(self,old)
