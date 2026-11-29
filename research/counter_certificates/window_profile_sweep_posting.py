"""Exact constant-word formulas for original native posting roots and complete window boundaries."""

from all_key_raw_windows import Fenwick
from packed_digit_runs import require


def posting_costs(grain):
    """Return (whole-root cost, target root and hidden-subtrees cost) for the fixed archive."""
    require(type(grain) is int and grain >= 1, "positive original posting grain required")
    shift = (grain - 1).bit_length()
    mask = (1 << shift) - 1

    def hashes(count):
        require(count >= 0, "invalid original posting count")
        return 2 * (count & mask) + (count >> shift).bit_count() - 1 if count else 0

    def complete_blocks(count):
        remainder = count & mask
        return 2 * remainder - remainder.bit_count()

    def page(count, lo, hi, latest):
        require(0 <= lo <= hi <= count, "incorrect original posting ranks")
        if not count:
            return 0
        first = max(0, (hi if latest else lo) - 1)
        after = min(count, hi + 1)
        point = after - 1
        height = (point ^ count).bit_length() - 1
        peak_end = ((point >> height) + 1) << height
        return (hashes(count) + complete_blocks(first) +
                complete_blocks(peak_end - after) + hashes(count - peak_end))

    return hashes, page


def all_posting_rates(dates, posts, families, grain, *, key_weights=None):
    """Sum a fixed native posting archive's target work over all registered keys.

    A family supplies (issue, lower, upper, latest, per-key mass). Bounds can
    move in either direction. Mixing modes requires separate families.
    """
    require(all(0 < n for n in dates) and all(a < b for a, b in zip(dates, dates[1:])),
            "posting costs require increasing true release sizes")
    n = dates[-1] if dates else 0
    occurrences = [[] for _ in range(n)]
    weights = []
    for key, positions in posts.items():
        omega = 1 if key_weights is None else key_weights[key]
        require(omega >= 0, "negative historical name weight")
        index = len(weights)
        weights.append(omega)
        previous = -1
        for pos in positions:
            require(previous < pos < n, "original posting positions must increase")
            if omega:
                occurrences[pos].append(index)
            previous = pos
    offsets = [0]
    ordered = []
    for keys in occurrences:
        ordered.extend(keys)
        offsets.append(len(ordered))
    del occurrences
    _, page = posting_costs(grain)
    total = moves = 0
    for family in families:
        ranks = [[0, 0, 0] for _ in weights]
        seen = [-1] * len(weights)
        former = [0] * len(weights)
        bounds = (0, 0, 0)
        mode = None
        cost = 0
        for j, (epoch, lo, hi, latest, rate) in enumerate(family):
            require(0 <= epoch < len(dates) and 0 <= lo <= hi <= dates[epoch] and rate >= 0,
                    "invalid posting window profile")
            require(mode is None or latest == mode, "different query modes in one posting family")
            mode = latest
            target = (dates[epoch], lo, hi)
            touched = []
            for axis, (before, after) in enumerate(zip(bounds, target, strict=True)):
                if before == after:
                    continue
                step = 1 if before < after else -1
                first, stop = offsets[min(before, after)], offsets[max(before, after)]
                moves += stop - first
                for location in range(first, stop):
                    key = ordered[location]
                    if seen[key] != j:
                        former[key] = page(*ranks[key], latest)
                        seen[key] = j
                        touched.append(key)
                    ranks[key][axis] += step
            for key in touched:
                cost += weights[key] * (page(*ranks[key], latest) - former[key])
            total += rate * cost
            bounds = target
    return total, moves


def sweep_posting_rates(dates, posts, profiles, grain, *, key_weights=None):
    """Price arbitrary original full/latest profiles by weighted rank-interval changes.

    Each (issue, lo, hi, latest, per-key rate) may occur in any order. Forming
    the f-th posting creates O(1 + v2(f)) suffix changes, hence O(P) in total.
    """
    require(all(0 < n for n in dates) and all(a < b for a, b in zip(dates, dates[1:])),
            "posting costs require increasing true release sizes")
    n = dates[-1] if dates else 0
    issued = [[] for _ in range(n + 1)]
    left_endpoint = [0] * (n + 1)
    for epoch, lo, hi, latest, rate in profiles:
        require(0 <= epoch < len(dates) and 0 <= lo <= hi <= dates[epoch] and rate >= 0,
                "invalid posting window profile")
        if rate:
            issued[dates[epoch]].append((hi, rate))
            left_endpoint[hi if latest else lo] += rate

    changes = [[] for _ in range(n)]
    for key, sequence in posts.items():
        omega = 1 if key_weights is None else key_weights[key]
        require(omega >= 0, "negative historical name weight")
        previous = -1
        for f, pos in enumerate(sequence, 1):
            require(previous < pos < n, "original posting positions must increase")
            if omega:
                changes[pos].append((sequence, f, omega))
            previous = pos

    hashes, _ = posting_costs(grain)
    shift = (grain - 1).bit_length()
    mask = (1 << shift) - 1
    def left_cost(count):
        low = max(0, count - 1) & mask
        return 2 * low - low.bit_count()

    ends = Fenwick(n + 1)
    live_dates = live_lower = total = rectangles = 0
    for pos in reversed(range(n)):
        for hi, rate in issued[pos + 1]:
            ends.add(hi, rate)
            live_dates += rate
        live_lower += left_endpoint[pos + 1]
        for seq, f, omega in changes[pos]:
            suffix = 0

            def update(a, b, delta):
                nonlocal suffix, rectangles
                if delta and a < b:
                    first = 0 if a == 0 else seq[a - 1] + 1
                    after = seq[b - 1] + 1
                    suffix += delta * ends.interval(first, after)
                    rectangles += 1

            chunk = f & -f
            height = chunk.bit_length() - 1
            unchanged = f - chunk
            # Every pre-existing high peak in [0,unchanged) has a right
            # remainder whose new size has the same v2 as f.
            slope = 2 if height < shift else 1 - (height - shift) - 2 * mask
            update(0, unchanged, slope)
            if chunk == 1 and unchanged:
                update(unchanged - (unchanged & -unchanged), unchanged, -1)
            # The old (chunk-1)-tail's ragged sibling forest disappears.
            a, width = unchanged, chunk // 2
            while width:
                b = a + width
                update(a, b, -hashes(f - 1 - b))
                a, width = b, width // 2
            # A newly formed complete parent contributes its right child when
            # z lies in its left child, for as long as this parent exists.
            half = 1
            while half < chunk:
                update(f - 2 * half, f - half, hashes(half))
                half *= 2
            whole = live_dates * (hashes(f) - hashes(f - 1))
            left = live_lower * (left_cost(f) - left_cost(f - 1))
            total += omega * (whole + left + suffix)
    require(total >= 0, "negative integrated native posting work")
    return total, rectangles
