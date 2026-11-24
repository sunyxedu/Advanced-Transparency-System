"""Layer costs and disclosure schedules for exact historical native multiproofs on a perfect map."""

from collections import deque

from packed_digit_runs import require


def boundaries(height, leaves):
    """Native side operands for the ordinary minimal joint proof. Leaves have height zero."""
    active = set(leaves)
    require(active and min(active) >= 0 and max(active) < 1 << height, 'invalid native query')
    sides = []
    for j in range(height):
        sides.extend((j, i ^ 1) for i in active if (i ^ 1) not in active)
        active = {i >> 1 for i in active}
    return tuple(sides)


def hits(height, leaves):
    active = set(leaves)
    counts = [len(active)]
    for _ in range(height):
        active = {i >> 1 for i in active}
        counts.append(len(active))
    return tuple(counts)


def weights(height, layers):
    """Dotting these coefficients with occupied counts gives exact work for homogeneous levels."""
    kept = set(layers)
    require(all(0 < j < height for j in kept), 'invalid retained proper level')
    a = height
    coeff = [0] * (height + 1)
    for j in reversed(range(1, height)):
        if j in kept:
            a = j
        else:
            coeff[a] += 1 << (a - j)
            coeff[j] -= 1
    return tuple(coeff)


def worst(coeff, k, *, exact=False):
    """Maximize a linear occupied-level tariff, returning a realizable profile, in O(height*k)."""
    h = len(coeff) - 1
    require(1 <= k <= 1 << h, 'invalid multiplicity')
    previous = [None] + [coeff[0] * n if not exact or n == k else None for n in range(1, k + 1)]
    trace = []
    for j in range(1, h + 1):
        size = min(k, 1 << (h - j))
        current, choice = [None] * (size + 1), [None] * (size + 1)
        window = deque()
        cursor = 1
        for parents in range(1, size + 1):
            while cursor <= min(2 * parents, len(previous) - 1):
                val = previous[cursor]
                if val is not None:
                    while window and previous[window[-1]] <= val:
                        window.pop()
                    window.append(cursor)
                cursor += 1
            while window and window[0] < parents:
                window.popleft()
            if window:
                pick = window[0]
                current[parents] = coeff[j] * parents + previous[pick]
                choice[parents] = pick
        trace.append(choice)
        previous = current
    profile = [1]
    for row in reversed(trace):
        profile.append(row[profile[-1]])
    return previous[1], tuple(reversed(profile))


def realize(profile):
    """Realize any feasible occupied-node counts by splitting as many live parents as needed."""
    require(profile[-1] == 1, 'missing occupied root')
    parents = [0]
    for count in reversed(profile[:-1]):
        require(len(parents) <= count <= 2 * len(parents), 'unrealizable native query profile')
        twice = count - len(parents)
        parents = [2 * i + bit for j, i in enumerate(parents) for bit in range(2 if j < twice else 1)]
    return tuple(parents)


def reverse_bits(value, width):
    result = 0
    for _ in range(width):
        result = result * 2 + (value & 1)
        value >>= 1
    return result


def harvest_depth(height, batch, cardinality, width):
    size = 1 << height
    require(0 < cardinality <= size and 0 < batch <= size and not batch & (batch - 1) and
            0 < width <= cardinality and not width & (width - 1), 'invalid native transaction or write group')
    separation = height - max(width, batch).bit_length()
    holes = ((size - cardinality) // width + 2).bit_length() - 2
    return max(0, min(separation, holes))


def diagonal(height, batch, cardinality, epochs, *, width=None):
    """Native transactions and the exact updates disclosed. Padding may greatly exceed the seed group."""
    size = 1 << height
    require(0 < cardinality <= size, 'invalid native transaction')
    length = 1 << (cardinality.bit_length() - 1) if width is None else width
    limit = harvest_depth(height, batch, cardinality, length)
    require(epochs > 0 and epochs * batch % length == 0, 'unaligned harvest horizon')
    work = epochs * batch
    for start in range(size, size + work, length):  # prior overwrites make the victims noninitial
        stop = ((start + length + batch - 1) // batch) * batch - 1
        selected = [reverse_bits(t % size, height) for t in range(start, start + length)]
        targets = [(j, (slot >> j) ^ 1, start + i - ((size >> j) // 2))
                   for i, slot in enumerate(selected) for j in range(1, limit + 1)]
        if length < cardinality:
            # Inside a seed's aligned cell only it and its leaf sibling lie outside its victims.
            cell_width = 1 << (limit + 1)
            occupied = {slot // cell_width for slot in selected}
            selected.extend(i ^ 1 for i in selected[:cardinality - length])
            cell = 0
            while len(selected) < cardinality:
                if cell not in occupied:
                    first = cell * cell_width
                    count = min(cell_width, cardinality - len(selected))
                    selected.extend(range(first, first + count))
                cell += 1
        yield stop, selected, targets


def coded_lower(height, batch, cardinality, budget, epochs):
    """Finite transcript lower bound in independent digest words, and the attaining harvest width/depth."""
    require(budget >= 0 and epochs > 0, 'invalid oracle or release budget')
    total = epochs * batch
    choices = [(0, 0, 0)]
    for power in range(cardinality.bit_length()):
        width = 1 << power
        if total % width == 0:
            depth = harvest_depth(height, batch, cardinality, width)
            choices.append((total * depth - total // width * budget, width, depth))
    return max(choices)


def level_batches(height, j, cardinality):
    """Expose every height-j node in a snapshot using full transactions of exactly this cardinality."""
    d, s = 1 << height, 1 << j
    a = d // s
    require(1 <= j < height and 0 < cardinality < d, 'invalid hidden subtree')
    r = min(cardinality, (d - cardinality) // s, a // 2)
    require(r > 0, 'this node cannot be an opaque side operand')
    for parity in range(2):
        for first in range(0, a // 2, r):
            blocks = tuple(2 * i + parity for i in range(first, min(first + r, a // 2)))
            hidden = set(blocks)
            selected = {(i ^ 1) * s for i in blocks}
            for slot in range(d):
                if len(selected) == cardinality:
                    break
                if slot // s not in hidden:
                    selected.add(slot)
            require(len(selected) == cardinality, 'insufficient padding leaves')
            yield blocks, selected


def bottom_levels(d, cardinality, budget):
    """All hidden components together then need at most budget additional native hashes."""
    require(d > 0 and not d & (d - 1) and 0 < cardinality <= d and budget >= 0, 'invalid cold budget')
    missing = d - cardinality
    if budget >= missing - missing.bit_count():
        return ()
    q = (missing + budget) // (budget + 1)
    depth = min((q - 1).bit_length(), d.bit_length() - 2)
    return tuple(range(1, depth + 1))
