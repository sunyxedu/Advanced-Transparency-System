"""Integrate explicit weighted multiproofs and RFC consistency paths at issued raw roots."""

from packed_digit_runs import require
from raw_rfc_lifetimes import perfect_address


class RfcCalendar:
    """Address the original tree at each issued size using only the size sequence."""

    def __init__(self, dates):
        self.dates = tuple(dates)
        self.spine_starts = [0]
        previous = 0
        for size in self.dates:
            require(type(size) is int and previous < size < (1 << 63), "invalid original issue calendar")
            self.spine_starts.append(self.spine_starts[-1] + size.bit_count() - 1)
            previous = size
        self.n = previous
        self.perfect_count = 2 * self.n - self.n.bit_count()


def compile_explicit_frontiers(plan, batches, consistency=(), *, points=()):
    """Return direct logical raw operand rates and compact-batch statistics.

    A batch is (issue index, strictly increasing raw positions, weight). A
    consistency job is (old raw size, issue index, weight); the old size need
    not occur in the publication calendar. An ordinary RFC point job is (issue
    index, position, weight) and reads just the sibling path. None denotes the
    empty genesis issue. Empty batches and empty/equal-size consistency proofs
    read nothing.

    Direct rates include selected leaves, opaque frontier hashes, and RFC
    consistency words and ordinary point siblings at their actual addresses.
    ``fixed_outer`` counts joins in nonempty compact proofs only. The algorithm
    consumes position iterables once and preserves integer or fractional mass.
    """
    dates = plan.dates
    perfect = plan.perfect_count
    direct = [0] * (perfect + plan.spine_starts[-1])
    crossing = [0] * perfect
    peak_mass = [0] * perfect
    # A q-peak issue has q-1 ragged addresses in RawPlan, hence q slots here.
    slots = len(dates) + len(direct) - perfect
    date_hits = [0] * slots
    rightmost = [0] * slots
    returned = [0] * plan.n
    old_mass = [0] * (plan.n + 1)
    nonempty = point_operands = consistency_operands = 0

    def held_size(issue):
        if issue is None:
            return 0
        require(type(issue) is int and 0 <= issue < len(dates), 'unknown held raw issue')
        return dates[issue]

    def mark(issue, n, positions, weight, expose):
        previous = previous_height = -1
        last_slot = -1
        for position in positions:
            require(type(position) is int and previous < position < n,
                    'expected strictly increasing positions in the held raw prefix')
            leaf = perfect_address(position + 1, 0)
            crossing[leaf] += weight
            if expose:
                returned[position] += weight
                direct[leaf] += weight

            height = (position ^ n).bit_length() - 1
            if height != previous_height:
                # The first bit differing from n selects a set bit of n, hence
                # an aligned peak. Groups occur in decreasing height order.
                end = (n >> height) << height
                peak = perfect_address(end, height)
                crossing[peak] -= weight
                rank = (n >> (height + 1)).bit_count()
                last_slot = plan.spine_starts[issue] + issue + rank
                date_hits[last_slot] += weight
            else:
                # Consecutive selected leaves with this LCA delimit two
                # adjacent nonempty runs inside their common subtree.
                lca_height = (previous ^ position).bit_length()
                end = ((position >> lca_height) + 1) << lca_height
                crossing[perfect_address(end, lca_height)] -= weight
            previous, previous_height = position, height
        if last_slot >= 0:
            rightmost[last_slot] += weight
        return last_slot >= 0

    def point_depth(n, position):
        height = (n ^ position).bit_length() - 1
        # Each earlier peak contributes a side in the right comb. If a later
        # peak exists, the entire later suffix contributes one more side.
        return height + (n >> (height + 1)).bit_count() + bool(n % (1 << height))

    for issue, positions, weight in batches:
        n = held_size(issue)
        require(weight >= 0, 'negative raw frontier weight')
        if mark(issue, n, positions, weight, True):
            nonempty += weight

    for issue, position, weight in points:
        n = held_size(issue)
        require(weight >= 0, 'negative raw point weight')
        mark(issue, n, (position,), weight, False)
        point_operands += weight * point_depth(n, position)

    for old, issue, weight in consistency:
        n = held_size(issue)
        require(type(old) is int and 0 <= old <= n and weight >= 0,
                'invalid old raw size or consistency weight')
        if old == 0 or old == n:
            continue
        position = old - 1
        mark(issue, n, (position,), weight, False)
        old_mass[old] += weight
        valuation = (old & -old).bit_length() - 1
        consistency_operands += weight * (point_depth(n, position) - valuation + bool(old & (old - 1)))

    for issue, n in enumerate(dates):
        # Fold peaks from the right. Each extra peak creates exactly one
        # nonperfect address, in the same right-to-left order as RawPlan.
        next_ragged = perfect + plan.spine_starts[issue]
        slot = plan.spine_starts[issue + 1] + issue
        suffix = None
        suffix_hits = 0
        end = n
        while end:
            width = end & -end
            peak = perfect_address(end, width.bit_length() - 1)
            peak_mass[peak] += date_hits[slot]
            suffix_hits += rightmost[slot]
            if suffix is None:
                suffix = peak
            else:
                direct[peak] += suffix_hits - date_hits[slot]
                direct[suffix] += rightmost[slot]
                suffix = next_ragged
                next_ragged += 1
            slot -= 1
            end -= width

    half = 1
    height = 0
    while 2 * half <= plan.n:
        for end in range(2 * half, plan.n + 1, 2 * half):
            left = perfect_address(end - half, height)
            right = perfect_address(end, height)
            parent = right + 1
            crossing[parent] += crossing[left] + crossing[right]
            hits = crossing[parent] + peak_mass[parent]
            direct[left] += hits - crossing[left]
            direct[right] += hits - crossing[right]
        half *= 2
        height += 1

    # RFC SUBPROOF stops at the last aligned block ending at old. A singleton
    # frontier descends the block's rightmost path one step per trailing zero.
    for old, weight in enumerate(old_mass):
        if not weight:
            continue
        block = old & -old
        if block != old:
            direct[perfect_address(old, block.bit_length() - 1)] += weight
        width = 1
        height = 0
        while width < block:
            direct[perfect_address(old - width, height)] -= weight
            width *= 2
            height += 1

    return direct, dict(returned=returned, nonempty=nonempty, consistency_operands=consistency_operands,
                        point_operands=point_operands,
                        fixed_outer=sum(direct) - point_operands - consistency_operands - nonempty)
