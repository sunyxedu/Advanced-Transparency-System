"""Canonical original NPATOM/NPJOIN result references for a batch of authenticated rank slices."""

from collections import Counter, defaultdict
from heapq import heappop, heappush, merge

from ct_cold_disclosure import TreeHash
from nested_postings import atom, join
from packed_digit_runs import require


def _unite(spans):
    result = []
    for a,b in sorted(spans):
        if result and a <= result[-1][1]:
            result[-1] = result[-1][0],max(result[-1][1],b)
        else:
            result.append((a,b))
    return result


def _ends(residue, width, spans):
    for low,high in spans:
        yield from range(residue+(low+1)*width,residue+(high+1)*width,width)


def native_ranges(leaves, requested, *, combine=join):
    """Build only native subexpressions demanded by the distinct intervals, in right-end order."""
    n = len(leaves)
    ordered = sorted(set(requested))
    levels = defaultdict(lambda:defaultdict(list))
    ending = defaultdict(list)
    answers = {}
    work = Counter()
    for start,end in ordered:
        require(0 <= start <= end <= n,'invalid certified result ranks')
        length = end-start
        if not length:
            answers[start,end] = None
            continue
        ending[end].append(length)
        w = 2
        while w <= length:
            q,r = divmod(start,w)
            levels[w][r].append((q,q+length//w))
            work['interval_inputs'] += 1
            w *= 2
    heap, streams, rings = [],{},{}
    for w,groups in levels.items():
        pieces = {r:_unite(spans) for r,spans in groups.items()}
        work['interval_runs'] += sum(map(len,pieces.values()))
        streams[w] = merge(*(_ends(r,w,spans) for r,spans in pieces.items()))
        rings[w] = {}
        heappush(heap,(next(streams[w]),w))
    def perfect(end,width):
        if width == 1:
            return leaves[end-1]
        at,word = rings[width][end%(width+1)]
        require(at == end,'expired or unscheduled native power cell')
        return word
    for end in sorted(ending):
        while heap and heap[0][0] <= end:
            p,w = heappop(heap)
            half = w//2
            value = combine(perfect(p-half,half),perfect(p,half))
            rings[w][p%(w+1)] = p,value
            work['perfect_joins'] += 1
            nxt = next(streams[w],None)
            if nxt is not None:
                heappush(heap,(nxt,w))
        memo = {}
        def suffix(length):
            w = 1 << (length.bit_length()-1)
            if length == w:
                return perfect(end,w)
            if length not in memo:
                tail = length-w
                memo[length] = combine(perfect(end-tail,w),suffix(tail))
                work['ragged_joins'] += 1
            return memo[length]
        for length in ending[end]:
            answers[end-length,end] = suffix(length)
        work['peak_right_suffixes'] = max(work['peak_right_suffixes'], len(memo))
    require(not heap, 'orphaned future native power events')
    work['ring_slots'] = sum(map(len,rings.values()))
    work['distinct_scopes'] = len(ordered)
    return answers,work


def content_roots(batch, *, known_joins=None):
    """The independent result binds the sequence of true (raw position, RFC leaf hash) pairs."""
    leaves = {p:atom(p,TreeHash.leaf(raw)) for p,raw in batch.payloads.items()}
    by_key = defaultdict(list)
    for key,a,b in batch.spans:
        by_key[key].append((a,b))
    tables, total = {},Counter()
    def combine(left,right):
        if known_joins is not None and (left,right) in known_joins:
            total['reused_original_joins'] += 1
            return known_joins[left,right]
        return join(left,right)
    for k,spans in by_key.items():
        words = [leaves[p] for p in batch.columns[k]]
        tables[k],work = native_ranges(words,spans,combine=combine)
        peak = work.pop('peak_right_suffixes',0)
        total['peak_right_suffixes'] = max(total['peak_right_suffixes'],peak)
        total['max_key_ring_slots'] = max(total['max_key_ring_slots'],work['ring_slots'])
        total.update(work)
    return tuple(tables[k][a,b] for k,a,b in batch.spans),total


class AllEndingRanges:
    """Stream every new suffix result reference using bounded chronological rings."""
    def __init__(self):
        self.size = 0
        self.levels = []

    def append(self, value):
        self.size += 1
        end = self.size
        count = end.bit_length()
        while len(self.levels) < count:
            self.levels.append([None]*((1 << len(self.levels))+1))
        def get(k, e):
            return self.levels[k][e%len(self.levels[k])]
        for k in range(count):
            if k:
                half = 1 << (k-1)
                value = join(get(k-1,end-half),get(k-1,end))
            self.levels[k][end%len(self.levels[k])] = value
        result = [None]
        for length in range(1,end+1):
            k = length.bit_length()-1
            rem = length-(1 << k)
            left = get(k,end-rem)
            result.append(join(left,result[rem]) if rem else left)
        return result
