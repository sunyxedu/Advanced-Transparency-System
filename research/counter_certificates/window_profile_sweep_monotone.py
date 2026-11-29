"""Integrate a monotone family of original full or latest RFC proof windows."""

from native_consistency_cache import coded
from packed_digit_runs import require
from raw_rfc_lifetimes import perfect_address
from window_profile_sweep_full import changed_parents, peaks


def first_above(bounds, n):
    """For each original ordinal p, give the first profile whose bound exceeds p."""
    after = []
    j = 0
    for pos in range(n + 1):
        while j < len(bounds) and bounds[j] <= pos:
            j += 1
        after.append(j)
    return after


def partial_peak_counts(profiles, dates, occurrences, keys):
    """Compute distinct-key masses for the disjoint-peak boundary that contains lo."""
    result = [None] * len(profiles)
    frequency = [0] * keys
    mass = left = right = 0
    for j, (e, lo, hi, rate) in enumerate(profiles):
        n = dates[e]
        if not rate or lo == hi:
            continue
        height = (lo ^ n).bit_length() - 1
        a = (lo >> height) << height
        b = a + (1 << height)
        if a == lo or b >= hi:
            continue
        # Expanding [0,n) can only enlarge the old maximal complete peak;
        # increasing lo can move to a peak strictly on its right.
        require(left <= lo < b and right <= b, "nonmonotone left-cut peak")
        for pos in range(right, b):
            for key, _, _, omega in occurrences[pos]:
                if not frequency[key]:
                    mass += omega
                frequency[key] += 1
        for pos in range(left, lo):
            for key, _, _, omega in occurrences[pos]:
                frequency[key] -= 1
                if not frequency[key]:
                    mass -= omega
        left, right = lo, b
        result[j] = mass
    return result


class LastInPeaks:
    """One selected last marker per live key, charged to the current release's peak."""

    def __init__(self, occurrences):
        self.occurrences = occurrences
        self.at = [0] * len(occurrences)
        self.masses = [0] * (len(occurrences).bit_length() + 1)
        self.n = self.lo = self.hi = self.total = 0

    def change(self, pos, delta):
        height = (self.n ^ pos).bit_length() - 1
        self.masses[height] += delta
        self.at[pos] += delta
        self.total += delta

    def advance(self, n, lo, hi):
        # There is just one current peak per set bit. When the size advances
        # across a carry, merge exactly the occupied lower heights.
        for size in range(self.n, n):
            height = 0
            mass = 0
            carries = size
            while carries & 1:
                mass += self.masses[height]
                self.masses[height] = 0
                carries >>= 1
                height += 1
            self.masses[height] = mass
        self.n = n
        for pos in range(self.hi, hi):
            for _, previous, _, omega in self.occurrences[pos]:
                if self.lo <= previous:
                    self.change(previous, -omega)
                self.change(pos, omega)
        for pos in range(self.lo, lo):
            if self.at[pos]:
                self.change(pos, -self.at[pos])
        self.lo, self.hi = lo, hi
        prefix = {0: 0}
        for start, stop in peaks(n):
            prefix[stop] = prefix[start] + self.masses[(stop - start).bit_length() - 1]
        return prefix


def compile_monotone_rates(plan, posts, profiles, *, latest=False, key_weights=None):
    """Compile (issue, lo, hi, per-key rate), in nondecreasing issue/lo/hi order.

    The producer's raw-operand rates use true ordinal addresses. A key may have
    an immutable nonnegative multiplier, including a non-integer exact weight.
    """
    n = plan.n
    profiles = list(profiles)
    cumulative = [0]
    before = (0, 0, 0)
    for epoch, lo, hi, weight in profiles:
        require(0 <= epoch < len(plan.dates) and 0 <= lo <= hi <= plan.dates[epoch]
                and weight >= 0, "invalid historical monotone window")
        cutoff = plan.dates[epoch]
        require(before[0] <= cutoff and before[1] <= lo and before[2] <= hi,
                "release and both absolute bounds must be nondecreasing within a family")
        before = cutoff, lo, hi
        cumulative.append(cumulative[-1] + weight)
    after_lo = first_above([lo for _, lo, _, _ in profiles], n)
    after_hi = first_above([hi for _, _, hi, _ in profiles], n)
    occurrences = [[] for _ in range(n)]
    for key_index, (key, sequence) in enumerate(posts.items()):
        omega = 1 if key_weights is None else key_weights[key]
        require(omega >= 0, "negative historical name weight")
        previous = -1
        for i, pos in enumerate(sequence):
            require(previous < pos < n, "original posting positions must increase")
            if omega:
                successor = sequence[i + 1] if i + 1 < len(sequence) else n
                occurrences[pos].append((key_index, previous, successor, omega))
            previous = pos

    static = [] if latest else [0] * plan.perfect_count
    mass = [0] * plan.perfect_count
    direct = [0] * len(plan.values)
    returned = [0] * n
    for pos, members in enumerate(occurrences):
        leaf = perfect_address(pos + 1, 0)
        first = after_hi[pos]
        if latest:
            for _, _, successor, omega in members:
                end = min(after_lo[pos], after_hi[successor])
                if first < end:
                    mass[leaf] += omega * (cumulative[end] - cumulative[first])
        else:
            static[leaf] = sum(omega for _, _, _, omega in members)
            if first < after_lo[pos]:
                mass[leaf] = static[leaf] * (cumulative[after_lo[pos]] - cumulative[first])
            for _, prior, _, omega in members:
                if prior < 0:
                    continue
                height = (prior ^ pos).bit_length()
                stop = ((pos >> height) + 1) << height
                if stop <= n:
                    parent = perfect_address(stop, height)
                    static[parent] -= omega
                    if first < after_lo[prior]:
                        mass[parent] -= omega * (cumulative[after_lo[prior]] - cumulative[first])
        returned[pos] = direct[leaf] = mass[leaf]
    for end in range(1, n + 1):
        half = 1
        height = 0
        while not end % (2 * half):
            left, right = perfect_address(end - half, height), perfect_address(end, height)
            parent = perfect_address(end, height + 1)
            mass[parent] += mass[left] + mass[right]
            direct[left] += mass[parent] - mass[left]
            direct[right] += mass[parent] - mass[right]
            if not latest:
                static[parent] += static[left] + static[right]
            height += 1
            half *= 2

    partial = [] if latest else partial_peak_counts(profiles, plan.dates, occurrences, len(posts))
    live = LastInPeaks(occurrences)
    nonempty = corrections = 0
    for j, (epoch, lo, hi, weight) in enumerate(profiles):
        if not weight or lo == hi:
            continue
        cutoff = plan.dates[epoch]
        prefix = live.advance(cutoff, lo, hi)
        nonempty += weight * live.total

        def clipped(start, width):
            stop = start + width
            if hi <= start or stop <= lo:
                return 0
            if latest:
                right = live.total if hi <= stop else prefix[stop]
                return right - (0 if start <= lo else prefix[start])
            if hi <= stop:
                return live.total - (0 if start <= lo else prefix[start])
            if lo <= start:
                return static[perfect_address(stop, width.bit_length() - 1)]
            require(partial[j] is not None, "unscheduled left-cut peak in monotone profile")
            return partial[j]

        for start, width, left, sign in changed_parents(cutoff, n):
            whole = clipped(start, width)
            for a, w in ((start, left), (start + left, width - left)):
                direct[coded(plan, epoch, a, w)] += sign * weight * (whole - clipped(a, w))
            corrections += 1
    require(all(x >= 0 for x in direct), "negative monotone historical raw rate")
    return direct, dict(nonempty=nonempty, returned=returned, fixed_outer=sum(direct) - nonempty,
                        boundary_parents=corrections)
