"""Exact direct-hash caching for RFC consistency proofs at arbitrary original publication sizes."""

from bisect import bisect_right

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rfc_catalog_query import consistency_path
from rfc_disk_paths import trailing
from vindex_history import uint


def all_depths(peaks, factor, allowance):
    """Sorted depths to retain when any earlier prefix may be queried."""
    terminal = peaks-1
    first = 1
    anchors = []
    while first < terminal:
        length = 1 if first == 1 else first+1
        end = first + factor*length + allowance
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
    intervals = sorted((j+factor*length+allowance, j) for j,length in demands
                       if j+factor*length+allowance < terminal)
    anchors = []
    for end, start in intervals:
        if not anchors or anchors[-1] < start:
            anchors.append(end)
    return tuple(anchors)


class SuffixCache:
    """Perfect subtree digests are stored separately. The calendar restricts the guaranteed hash budget."""

    def __init__(self, factor, allowance=0, *, published_only=False):
        require(uint(factor) and uint(allowance) and type(published_only) is bool, 'invalid digest budget')
        self.factor, self.allowance = factor, allowance
        self.calendar = PublishedCuts() if published_only else None
        self.rows = {}
        self.last = self.hashes = self.stored = 0

    def publish(self, size, peaks):
        require(uint(size) and size>self.last and len(peaks)==size.bit_count(), 'incorrect current peak count or order')
        if self.calendar is None:
            depths = all_depths(len(peaks), self.factor, self.allowance)
        else:
            depths = calendar_depths(len(peaks), self.calendar.demands(size), self.factor, self.allowance)
        row = []
        if depths:
            needed = set(depths)
            node = peaks[-1]
            for j in range(len(peaks)-2, depths[0]-1, -1):
                node = TreeHash.join(peaks[j],node)
                self.hashes += 1
                if j in needed:
                    row.append((j,node))
            row.reverse()
        self.rows[size] = tuple(row)
        self.stored += len(row)
        if self.calendar is not None:
            self.calendar.add(size)
        self.last = size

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
