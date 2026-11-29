"""Integrate every old registered key's genuine raw multiproof for full and latest windows."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict

from native_consistency_cache import coded
from packed_digit_runs import require
from raw_rfc_lifetimes import perfect_address


class Fenwick:
    def __init__(self, size):
        self.values = [0] * (size + 1)

    def add(self, index, delta):
        i = index + 1
        while i < len(self.values):
            self.values[i] += delta
            i += i & -i

    def prefix(self, count):
        value = 0
        while count:
            value += self.values[count]
            count -= count & -count
        return value

    def interval(self, lo, hi):
        return self.prefix(hi) - self.prefix(lo)


class ProfileRanges:
    def __init__(self, profiles):
        self.lower = sorted({lo for _, lo, _, _ in profiles})
        coords = [set() for _ in range(len(self.lower) + 1)]
        for _, lo, hi, _ in profiles:
            i = bisect_left(self.lower, lo) + 1
            while i < len(coords):
                coords[i].add(hi)
                i += i & -i
        self.ends = [sorted(v) for v in coords]
        self.trees = [Fenwick(len(v)) for v in self.ends]

    def add(self, lo, hi, weight):
        i = bisect_left(self.lower, lo) + 1
        while i < len(self.ends):
            self.trees[i].add(bisect_left(self.ends[i], hi), weight)
            i += i & -i

    def selected(self, position, next_position):
        i = bisect_right(self.lower, position)
        value = 0
        while i:
            ends = self.ends[i]
            value += self.trees[i].interval(bisect_right(ends, position), bisect_right(ends, next_position))
            i -= i & -i
        return value


def compile_rates(plan, posts, full, latest):
    """A profile is (zero-based issue, lower bound, exclusive upper bound, rate per registered name)."""
    n = plan.n
    leafs = [[] for _ in range(n)]
    successors = defaultdict(list)
    for occurrences in posts.values():
        previous = -1
        for i, pos in enumerate(occurrences):
            require(previous < pos < n, "original postings must be distinct increasing ordinals")
            leafs[pos].append(previous)
            successors[pos].append(occurrences[i + 1] if i + 1 < len(occurrences) else n)
            previous = pos
    for e, lo, hi, weight in [*full, *latest]:
        require(0 <= e < len(plan.dates) and 0 <= lo <= hi <= plan.dates[e] and weight >= 0,
                "invalid historical raw-window distribution")
    starts, spans = plan._first, plan._size
    left, right, roots = plan._left, plan._right, plan.root_ids
    if any(u != alias for u, alias in enumerate(plan.canon)):
        # Identical bytes may occur at unrelated source positions with different
        # projected names. Native frontier requests are addressed by interval.
        left, right = [-1] * len(plan.values), [-1] * len(plan.values)
        for u, (a, width) in enumerate(zip(starts, spans, strict=True)):
            if width > 1:
                cut = 1 << ((width - 1).bit_length() - 1)
                left[u] = coded(plan, plan.birth[u], a, cut)
                right[u] = coded(plan, plan.birth[u], a + cut, width - cut)
        roots = [coded(plan, e, 0, n) for e, n in enumerate(plan.dates)]
    direct = [0] * len(plan.values)
    emitted = [0] * n
    seeds = direct.copy()
    unique_windows = {(lo, hi) for _, lo, hi, _ in [*full, *latest]}
    if full:
        unique_windows.update((a, a + w) for a, w in zip(starts, spans, strict=True))
    boundary = []
    for e, lo, hi, weight in full:
        if lo == hi or not weight:
            continue
        todo = [roots[e]]
        while todo:
            u = todo.pop()
            a, b = starts[u], starts[u] + spans[u]
            if lo <= a and b <= hi:
                seeds[u] += weight
                continue
            parent = max(a, lo), min(b, hi)
            unique_windows.add(parent)
            for child in (left[u], right[u]):
                first = max(starts[child], lo)
                end = min(starts[child] + spans[child], hi)
                own = (first, end) if first < end else (0, 0)
                unique_windows.add(own)
                boundary.append((child, weight, parent, own))
                if first < end:
                    todo.append(child)

    # A latest raw point exposes the sibling of each ancestor in the old tree.
    # Non-perfect parent occurrences are confined to their native publication.
    ragged = defaultdict(list)
    for e, lo, hi, weight in latest:
        if lo == hi or not weight:
            continue
        u = roots[e]
        while u >= plan.perfect_count:
            a, b = left[u], right[u]
            for dest, other in ((a, b), (b, a)):
                first = max(lo, starts[other])
                end = min(hi, starts[other] + spans[other])
                if first < end:
                    ragged[hi].append((dest, first, end, weight))
            u = b

    by_end = defaultdict(list)
    for a, b in unique_windows:
        by_end[b].append(a)
    distinct = {}
    last = Fenwick(n)
    for b in range(n + 1):
        if b:
            for prior in leafs[b - 1]:
                if prior >= 0:
                    last.add(prior, -1)
                last.add(b - 1, 1)
        for a in by_end.get(b, ()):
            distinct[a, b] = last.interval(a, b)
        for dest, lo, hi, w in ragged.get(b, ()):
            direct[dest] += w * last.interval(lo, hi)

    nonempty = sum(w * distinct[lo, hi] for _, lo, hi, w in [*full, *latest])
    if full:
        colors = [distinct[a, a + w] for a, w in zip(starts, spans, strict=True)]
        for u in reversed(range(len(direct))):
            if not seeds[u]:
                continue
            if left[u] < 0:
                direct[u] += seeds[u] * colors[u]
                emitted[starts[u]] += seeds[u] * colors[u]
            else:
                for v in (left[u], right[u]):
                    direct[v] += seeds[u] * (colors[u] - colors[v])
                    seeds[v] += seeds[u]
        for v, weight, parent, child in boundary:
            direct[v] += weight * (distinct[parent] - distinct[child])

    if latest:
        events = defaultdict(list)
        for e, lo, hi, w in latest:
            if lo < hi and w:
                events[plan.dates[e]].append((lo, hi, w))
        ranges = ProfileRanges(latest)
        positions = sorted(successors)
        patterns = {pos: Counter(successors[pos]) for pos in positions}
        memo = {}
        def point(pos):
            if pos not in memo:
                memo[pos] = sum(count * ranges.selected(pos, end) for end, count in patterns[pos].items())
            return memo[pos]
        for end in range(n, 0, -1):
            if end in events:
                memo.clear()
                for lo, hi, weight in events[end]:
                    ranges.add(lo, hi, weight)
            if end - 1 in patterns:
                mass=point(end - 1)
                direct[perfect_address(end, 0)] += mass
                emitted[end - 1] += mass
            height = 0
            half = 1
            while not end % (2 * half):
                lo, middle = end - 2 * half, end - half
                i, j, k = (bisect_left(positions, a) for a in (lo, middle, end))
                left_id, right_id = perfect_address(middle, height), perfect_address(end, height)
                direct[right_id] += sum(point(positions[h]) for h in range(i, j))
                direct[left_id] += sum(point(positions[h]) for h in range(j, k))
                height += 1
                half *= 2
    fixed_outer = sum(direct) - nonempty
    require(fixed_outer >= 0, "negative number of original raw-frontier joins")
    return direct, dict(nonempty=nonempty, fixed_outer=fixed_outer, distinct_intervals=len(unique_windows),
                        partial_edges=len(boundary), partial_latest=sum(map(len, ragged.values())), returned=emitted)
