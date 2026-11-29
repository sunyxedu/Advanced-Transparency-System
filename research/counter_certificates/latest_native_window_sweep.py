"""Integrate latest-key openings at arbitrary issued RFC sizes using two one-dimensional sweeps."""

from all_key_raw_windows import Fenwick
from packed_digit_runs import require
from raw_rfc_lifetimes import perfect_address, suffix_address


def latest_rates(plan, posts, profiles, *, key_weights=None):
    """Return direct logical raw operand rates and exact size statistics.

    Each (issue index, lower, exclusive upper, rate) applies to every name
    registered by that issue. An optional per-name factor is fixed over time.
    Profiles may arrive in any order, may reuse dates and may include equal raw
    byte values at different ordinals.
    """
    n = plan.n
    by_lower, by_upper = [None] * n, [None] * (n + 1)

    def append_at(buckets, index, item):
        if buckets[index] is None:
            buckets[index] = []
        buckets[index].append(item)

    for issue, lo, hi, rate in profiles:
        require(0 <= issue < len(plan.dates) and 0 <= lo <= hi <= plan.dates[issue]
                and rate >= 0, "invalid latest-window date, endpoints or mass")
        if lo < hi and rate:
            append_at(by_lower, lo, (hi, rate))
            append_at(by_upper, hi, (issue, lo, rate))

    changes = [None] * n
    for key, seq in posts.items():
        mass = 1 if key_weights is None else key_weights[key]
        require(mass >= 0, "negative name mass")
        previous = -1
        for i, position in enumerate(seq):
            require(type(position) is int and previous < position < n,
                    "original name ordinals must be strictly increasing")
            successor = seq[i + 1] if i + 1 < len(seq) else n
            append_at(changes, position, (previous, successor, mass))
            previous = position

    direct = [0] * len(plan.values)
    returned = [0] * n
    ends = Fenwick(n)
    for position in range(n):
        for hi, rate in by_lower[position] or ():
            ends.add(hi - 1, rate)
        # Ends are stored at hi-1, hence this integral is over position < hi <= successor.
        returned[position] = sum(mass * ends.interval(position, successor)
                                 for _, successor, mass in changes[position] or ())
        direct[perfect_address(position + 1, 0)] = returned[position]

    prefix = [0]
    for value in returned:
        prefix.append(prefix[-1] + value)
    # Temporarily use each aligned parent at every date, even before its birth.
    half = 1
    height = 0
    while 2 * half <= n:
        for end in range(2 * half, n + 1, 2 * half):
            middle = end - half
            direct[perfect_address(middle, height)] += prefix[end] - prefix[middle]
            direct[perfect_address(end, height)] += prefix[middle] - prefix[end - 2 * half]
        half *= 2
        height += 1

    last = Fenwick(n)
    suffix_mass = [0] * (n + 1)
    corrected = ragged = 0
    for hi in range(1, n + 1):
        position = hi - 1
        arrived = 0
        for previous, _, mass in changes[position] or ():
            if previous >= 0:
                last.add(previous, -mass)
            arrived += mass
        if arrived:
            last.add(position, arrived)

        for issue, lo, rate in by_upper[hi] or ():
            cutoff = plan.dates[issue]

            # Write the held prefix as aligned peaks, from left to right. Each
            # peak ending at b has width lowbit(b), so its last-marker sum is
            # literally Fenwick cell b. Only lo needs an arbitrary prefix read.
            baseline = last.prefix(lo)
            boundary = cutoff
            cumulative = 0
            # Work backwards from the right. Coverage after a boundary, rather
            # than the prefix before it, avoids needing another prefix query.
            while boundary:
                suffix_mass[boundary] = cumulative
                cumulative += last.values[boundary]
                boundary -= boundary & -boundary
            suffix_mass[0] = cumulative
            total = cumulative - baseline

            def before(bound):
                if bound <= lo:
                    return 0
                if bound >= cutoff:
                    return total
                # There are no last-marker entries at positions >= hi.
                return total - suffix_mass[bound]

            def charge_siblings(left, right, first, middle, end, signed_rate):
                mid_mass = before(middle)
                direct[right] += signed_rate * (mid_mass - before(first))
                direct[left] += signed_rate * (before(end) - mid_mass)

            # An unborn aligned parent that actually intersects [0,cutoff) must
            # straddle cutoff. There is at most one such interval at each height.
            half = 1
            height = 0
            while 2 * half <= n:
                width = 2 * half
                first = cutoff - cutoff % width
                end = first + width
                if end > n:
                    break
                if first < cutoff and first < hi:
                    middle = first + half
                    left = perfect_address(middle, height)
                    right = perfect_address(end, height)
                    charge_siblings(left, right, first, middle, end, -rate)
                    corrected += 1
                half = width
                height += 1

            # Actual non-perfect parents form just the RFC split's right spine.
            first = 0
            width = cutoff
            while width & (width - 1) and first < hi:
                height = width.bit_length() - 1
                middle = first + (1 << height)
                left = perfect_address(middle, height)
                remainder = cutoff - middle
                if remainder & (remainder - 1):
                    right = (plan.perfect_count + plan.spine_starts[issue]
                             + suffix_address(cutoff, middle, remainder))
                else:
                    right = perfect_address(cutoff, remainder.bit_length() - 1)
                charge_siblings(left, right, first, middle, cutoff, rate)
                ragged += 1
                first, width = middle, remainder

    nonempty = prefix[-1]
    return direct, dict(nonempty=nonempty, fixed_outer=sum(direct) - nonempty,
                        corrected_perfect=corrected, ragged_parents=ragged, returned=returned)
