"""Place static semantic snapshots for fresh reads with old raw cut and actual read-time deadlines."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import accumulate

from immutable_range_lws import left_minima


@dataclass(frozen=True)
class Read:
    needed: int
    arrival: int
    weight: int = 1
    fallback: int | None = None


@dataclass(frozen=True)
class Schedule:
    sites: tuple
    excess: int
    publication: int

    @property
    def total(self):
        return self.excess + self.publication


class _Histogram:
    """Evaluate sum w max(threshold - z, 0) over one static orthogonal bucket."""
    def __init__(self, pairs):
        freq = Counter()
        for z, w in pairs:
            freq[z] += w
        self.keys = sorted(freq)
        self.count = list(accumulate((freq[z] for z in self.keys), initial=0))
        self.mass = list(accumulate((z * freq[z] for z in self.keys), initial=0))

    def gain(self, threshold):
        i = bisect_left(self.keys, threshold)
        return threshold * self.count[i] - self.mass[i]


class Calendar:
    """A and B measure forward and backward *excess* above the no-gap answer.

    The left route costs A[h]-A[l]. An eligible later site r<=arrival costs B[r]-B[h].
    Each read may also have an independent fixed fallback. Genesis is always available.
    """
    def __init__(self, forward, backward, reads, opening_fees=None):
        self.forward = tuple(forward)
        self.backward = tuple(backward)
        n = self.size = len(self.forward) - 1
        if n < 0 or len(self.backward) != n + 1:
            raise ValueError('mismatched release arrays')
        for profile in (self.forward, self.backward):
            if profile[0] != 0 or any(type(x) is not int or x < 0 for x in profile):
                raise ValueError('expected a nonnegative, genesis-based tariff')
            if any(a > b for a, b in zip(profile, profile[1:])):
                raise ValueError('the forward and backward excess scales must be monotone')
        self.fees = tuple(opening_fees) if opening_fees is not None else (0,) * (n + 1)
        if len(self.fees) != n+1 or self.fees[0] or any(type(x) is not int or x < 0 for x in self.fees):
            raise ValueError('invalid static-publication tariff')
        self.combined = tuple(a+b for a, b in zip(self.forward, self.backward))
        self.reads = tuple(reads)
        grouped = Counter()
        by_h = [0] * (n+1)
        for q in self.reads:
            if not isinstance(q, Read) or any(type(x) is not int for x in (q.needed, q.arrival, q.weight)):
                raise ValueError('invalid historical read')
            if not 0 <= q.needed <= q.arrival <= n or q.weight < 0:
                raise ValueError('historical read predates its required source cut')
            if q.fallback is not None and (type(q.fallback) is not int or q.fallback < 0):
                raise ValueError('invalid fallback tariff')
            if q.needed == 0 or q.weight == 0:
                continue
            cap = min(self.forward[q.needed], q.fallback) if q.fallback is not None else self.forward[q.needed]
            if cap:
                grouped[q.needed, q.arrival, cap] += q.weight
                by_h[q.needed] += q.weight * cap
        self.cap_prefix = tuple(accumulate(by_h))
        buckets = defaultdict(list)
        for (h, t, cap), weight in grouped.items():
            left = self.forward[h] - cap
            right = -self.backward[h] - cap
            i = h
            while i <= n:
                j = t
                while j <= n:
                    buckets[i,j].append((left, right, weight))
                    j += j & -j
                i += i & -i
        self.tables = {k: (_Histogram((a,w) for a,b,w in entries),
                           _Histogram((b,w) for a,b,w in entries)) for k, entries in buckets.items()}

    def _gain(self, lo, hi, t, column, threshold):
        """Weighted one-sided gain in lo < needed <= hi, arrival <= t."""
        if lo >= hi or t <= 0:
            return 0
        result = 0
        for i0, sign in ((hi, 1), (lo, -1)):
            i = i0
            while i:
                j = t
                while j:
                    table = self.tables.get((i, j))
                    if table:
                        result += sign * table[column].gain(threshold)
                    j -= j & -j
                i -= i & -i
        return result

    def gap(self, left, right):
        """Excess for the reads strictly between consecutive selected sites."""
        n = self.size
        if not 0 <= left < right <= n + 1:
            raise ValueError('invalid consecutive calendar sites')
        high = right - 1
        total = self.cap_prefix[high] - self.cap_prefix[left]
        if right == n + 1:
            return total - self._gain(left, high, n, 0, self.forward[left])
        cut = bisect_right(self.combined, self.forward[left] + self.backward[right], left+1, right)
        middle = cut - 1
        # Up to middle the earlier route wins even if the later site is already public.
        total -= self._gain(left, middle, n, 0, self.forward[left])
        # Beyond it, only reads arriving before right must use the earlier route.
        total -= self._gain(middle, high, right-1, 0, self.forward[left])
        total -= self._gain(middle, high, n, 1, -self.backward[right])
        total += self._gain(middle, high, right-1, 1, -self.backward[right])
        return total

    def price(self, sites):
        sites = tuple(sites)
        if any(type(i) is not int or not 1 <= i <= self.size for i in sites) or tuple(sorted(set(sites))) != sites:
            raise ValueError('invalid selected snapshots')
        points = (0,) + sites + (self.size + 1,)
        excess = sum(self.gap(l, r) for l, r in zip(points, points[1:]))
        return Schedule(sites, excess, sum(self.fees[i] for i in sites))

    def frontier(self, count, *, statistics=None):
        """Minimum total for each exact number of published non-genesis sites up to count."""
        n = self.size
        if type(count) is not int or not 0 <= count <= n:
            raise ValueError('invalid snapshot count')
        results = [self.price(())]
        previous = [0] * (n + 1)
        parents = []
        calls = 0
        for k in range(1, count + 1):
            def score(r, l):
                nonlocal calls
                if l >= r:
                    return 1, l
                calls += 1
                return 0, previous[l] + self.gap(l, r)

            candidates = (0,) if k == 1 else range(k-1, n)
            best = left_minima(range(k, n+1), candidates, score)
            row = [0] * (n + 1)
            trace = [0] * (n + 1)
            for r, l in best.items():
                row[r] = score(r, l)[1] + self.fees[r]
                trace[r] = l
            parents.append(trace)
            last = min(range(k, n+1), key=lambda l: row[l] + self.gap(l, n+1))
            path = [last]
            for i in range(k - 1, 0, -1):
                last = parents[i][last]
                path.append(last)
            chosen = self.price(reversed(path))
            assert chosen.total == row[path[0]] + self.gap(path[0], n+1)
            results.append(chosen)
            previous = row
        if statistics is not None:
            statistics.update(smawk_oracle_calls=calls, histogram_buckets=len(self.tables))
        return results


@dataclass(frozen=True)
class Session:
    arrival: int
    windows: tuple
    weight: int = 1
    fallback: int | None = None


def raw_sessions(scan, sessions, opening_fees=None):
    """Compile exact shared scan work at one arrival into disjoint virtual demands.

    Each [a,h) uses independently licensable frame boundaries. A whole-session
    fallback caps the volume collectively. Trimming the latest scan mass is an
    algebraic representation of the alternative, including partial boundary cost.
    """
    scan = tuple(scan)
    if not scan or scan[0] != 0 or any(type(i) is not int or i < 0 for i in scan) or any(
            a>b for a,b in zip(scan,scan[1:])):
        raise ValueError('invalid raw scan prefix costs')
    requests=[]
    for session in sessions:
        if (not isinstance(session,Session) or type(session.arrival) is not int or
                not 0<=session.arrival<len(scan) or type(session.weight) is not int or session.weight<0):
            raise ValueError('invalid fresh session')
        left = session.fallback
        if left is not None and (type(left) is not int or left<0):
            raise ValueError('invalid whole-session alternative')
        merged=[]
        for a,h in sorted(session.windows):
            if type(a) is not int or type(h) is not int or not 0<=a<=h<=session.arrival:
                raise ValueError('an authenticated scan window is unavailable at session arrival')
            if a==h:
                continue
            if merged and a<=merged[-1][1]:
                merged[-1]=(merged[-1][0],max(h,merged[-1][1]))
            else:
                merged.append((a,h))
        for a,h in reversed(merged):
            volume=scan[h]-scan[a]
            if left is not None:
                volume=min(volume,left)
                left-=volume
            if volume:
                requests.append(Read(h,session.arrival,session.weight,volume))
            if left==0:
                break
    return Calendar(scan,(0,)*len(scan),requests,opening_fees)
