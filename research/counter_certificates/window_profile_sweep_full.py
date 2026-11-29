"""Price all historical full-window raw multiproofs at logical RFC addresses."""

from all_key_raw_windows import Fenwick
from native_consistency_cache import coded
from packed_digit_runs import require
from raw_rfc_lifetimes import perfect_address


def peaks(n):
    """Maximal aligned complete subtrees of [0,n), from left to right."""
    start = 0
    while start < n:
        width = 1 << ((n - start).bit_length() - 1)
        yield start, start + width
        start += width


def changed_parents(n, final):
    """Remove future complete parents crossing n and introduce the actual ragged parents."""
    width = 2
    while width <= final:
        start = n - n % width
        if start < n and start + width <= final:
            yield start, width, width // 2, -1
        width *= 2
    start = 0
    width = n
    while width & (width - 1):
        left = 1 << (width.bit_length() - 1)
        yield start, width, left, 1
        start += left
        width -= left


def compile_full_rates(plan, posts, profiles, *, key_weights=None):
    """Return raw operand and disclosed-row rates for (issue, lo, hi, per-key rate).

    Optional immutable nonnegative key_weights multiply each key's rate. The
    output indexes logical (start, length) addresses, even for equal raw bytes.
    """
    n = plan.n
    profiles = list(profiles)
    by_end = [[] for _ in range(n + 1)]
    clipped_queries = [[] for _ in range(n + 1)]
    partial_end = [None] * len(profiles)
    partial_value = [0] * len(profiles)
    active = Fenwick(n)
    changes = [0] * (n + 1)
    for j, (epoch, lo, hi, weight) in enumerate(profiles):
        require(0 <= epoch < len(plan.dates) and 0 <= lo <= hi <= plan.dates[epoch]
                and weight >= 0, "invalid full historical window")
        if not weight or lo == hi:
            continue
        by_end[hi].append(j)
        active.add(lo, weight)
        changes[lo] += weight
        changes[hi] -= weight
        for start, stop in peaks(plan.dates[epoch]):
            if start <= lo < stop:
                if start < lo and stop < hi:
                    partial_end[j] = stop
                    clipped_queries[stop].append(j)
                break

    previous_at = [[] for _ in range(n)]
    for key, positions in posts.items():
        weight = 1 if key_weights is None else key_weights[key]
        require(weight >= 0, "negative historical name weight")
        previous = -1
        for pos in positions:
            require(previous < pos < n, "original posting positions must increase")
            if weight:
                previous_at[pos].append((previous, weight))
            previous = pos

    static = [0] * plan.perfect_count
    integral = [0] * plan.perfect_count
    direct = [0] * len(plan.values)
    returned = [0] * n
    covers = 0
    for pos, occurrences in enumerate(previous_at):
        for j in by_end[pos]:
            _, lo, _, weight = profiles[j]
            active.add(lo, -weight)
        covers += changes[pos]
        leaf = perfect_address(pos + 1, 0)
        population = sum(weight for _, weight in occurrences)
        static[leaf] = population
        returned[pos] = integral[leaf] = direct[leaf] = covers * population
        for previous, weight in occurrences:
            if previous < 0:
                continue
            height = (pos ^ previous).bit_length()
            end = ((pos >> height) + 1) << height
            if end <= n:
                # Every containing complete interval receives one negative
                # charge at this LCA for the two consecutive equal-key rows.
                parent = perfect_address(end, height)
                static[parent] -= weight
                integral[parent] -= weight * active.prefix(previous + 1)

    for end in range(1, n + 1):
        half = 1
        height = 0
        while not end % (2 * half):
            parent = perfect_address(end, height + 1)
            left = perfect_address(end - half, height)
            right = perfect_address(end, height)
            static[parent] += static[left] + static[right]
            integral[parent] += integral[left] + integral[right]
            direct[left] += integral[parent] - integral[left]
            direct[right] += integral[parent] - integral[right]
            half *= 2
            height += 1

    last = Fenwick(n)
    registered = nonempty = 0
    changed = 0
    for hi in range(n + 1):
        if hi:
            for previous, weight in previous_at[hi - 1]:
                if previous >= 0:
                    last.add(previous, -weight)
                else:
                    registered += weight
                last.add(hi - 1, weight)
        for j in clipped_queries[hi]:
            lo = profiles[j][1]
            partial_value[j] = registered - last.prefix(lo)
        for j in by_end[hi]:
            epoch, lo, _, weight = profiles[j]
            cutoff = plan.dates[epoch]
            before_lo = last.prefix(lo)
            nonempty += weight * (registered - before_lo)
            prefix = {0: 0}
            for a, b in peaks(cutoff):
                # This maximal peak is one complete Fenwick cell at b.
                prefix[b] = prefix[a] + last.values[b]

            def clipped(start, width):
                stop = start + width
                if hi <= start or stop <= lo:
                    return 0
                if hi <= stop:
                    return registered - (before_lo if start <= lo else prefix[start])
                if lo <= start:
                    return static[perfect_address(stop, width.bit_length() - 1)]
                require(stop == partial_end[j], "unexpected second left-clipped release peak")
                return partial_value[j]

            for start, width, left, sign in changed_parents(cutoff, n):
                whole = clipped(start, width)
                middle = start + left
                for a, w in ((start, left), (middle, width - left)):
                    dest = coded(plan, epoch, a, w)
                    direct[dest] += sign * weight * (whole - clipped(a, w))
                changed += 1
    require(all(rate >= 0 for rate in direct), "negative corrected full-window operand rate")
    return direct, dict(returned=returned, nonempty=nonempty, fixed_outer=sum(direct) - nonempty,
                        boundary_parents=changed, left_clipped_peaks=sum(len(q) for q in clipped_queries))
