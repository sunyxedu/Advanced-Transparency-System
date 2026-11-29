"""Price arbitrary original posting windows in linear work when the distinct-coordinate grid fits."""

from array import array

from native_selectable_posting import _name_masses
from packed_digit_runs import require
from rank_page_cover import split_size


def _ranks(flags):
    """Return the number of distinct active endpoints <= x at position x+1, including x = -1."""
    out = array('Q', [0])
    previous = count = 0
    at = flags.find(b'\x01')
    while at >= 0:
        out.extend(array('Q', [count]) * (at - previous))
        count += 1
        out.append(count)
        previous = at + 1
        at = flags.find(b'\x01', previous)
    out.extend(array('Q', [count]) * (len(flags) - previous))
    return out


def _prefix_grid(rows, xrank, yrank, upper):
    stride = yrank[-1] + 1
    table = [0] * ((xrank[-1] + 1) * stride)
    for held, lo, hi, rate in rows:
        end = hi if upper else lo
        table[xrank[held + 1] * stride + yrank[end + 1]] += rate
    for row in range(stride, len(table), stride):
        total = 0
        for index in range(row + 1, row + stride):
            total += table[index]
            table[index] = total + table[index - stride]
    return table, stride


def target_posting_grid(plan, profiles, *, key_weights=None):
    """Return (rates or None, dimensions). None means the two grids exceed the deterministic cell limit.

    Grid admission, computation and live scalar storage are each O(N+G+L), for
    N raw ordinals, G distinct actual posting coordinates and L input profiles.
    """
    n = plan.n
    seen_n, seen_l, seen_u = (bytearray(n + 1) for _ in range(3))
    rows = []
    equal = True
    for issue, lo, hi, latest, rate in profiles:
        require(0 <= issue < len(plan.dates) and 0 <= lo <= hi <= plan.dates[issue]
                and type(latest) is bool and rate >= 0, "invalid original posting workload")
        if not rate:
            continue
        held = plan.dates[issue]
        left = hi if latest else lo
        rows.append((held, left, hi, rate))
        seen_n[held] = seen_l[left] = seen_u[hi] = 1
        equal = equal and left == hi
    ns, ls, us = sum(seen_n), sum(seen_l), sum(seen_u)
    cells = (ns + 1) * (ls + 1 + (0 if equal else us + 1))
    limit = n + len(plan.children) + len(rows) + 1
    shape = dict(held=ns, left=ls, upper=us, common=equal, cells=cells, limit=limit)
    if cells > limit:
        return None, shape

    direct = [0] * len(plan.children)
    if not rows:
        return _name_masses(plan, direct, key_weights), shape
    held_ranks = _ranks(seen_n)
    left_ranks = _ranks(seen_l)
    upper_ranks = left_ranks if seen_l == seen_u else _ranks(seen_u)
    left_table, left_stride = _prefix_grid(rows, held_ranks, left_ranks, False)
    upper_table, upper_stride = ((left_table, left_stride) if equal else
                                 _prefix_grid(rows, held_ranks, upper_ranks, True))

    def box(table, stride, yrank, a, b, lo, hi):
        old, new = a * stride, b * stride
        lower, upper = yrank[lo + 1], yrank[hi + 1]
        return (table[new + upper] - table[new + lower]) - (table[old + upper] - table[old + lower])

    for u, pair in enumerate(plan.children):
        if not pair:
            continue
        seq = plan.positions[plan.key_indices[u]]
        first, width = plan.starts[u], plan.widths[u]
        middle, end = first + split_size(width), first + width
        after = seq[end] if end < len(seq) else n
        a = held_ranks[seq[end - 1] + 1]
        b = held_ranks[(after if width & (width - 1) else n) + 1]
        left, right = pair
        direct[left] += box(left_table, left_stride, left_ranks, a, b, seq[middle], after)
        direct[right] += box(upper_table, upper_stride, upper_ranks, a, b, seq[first - 1] if first else -1,
                             seq[middle - 1])
    last = left_stride - 1
    for k, (seq, counts) in enumerate(zip(plan.positions, plan.counts, strict=True)):
        for count in counts:
            death = seq[count] if count < len(seq) else n
            old = held_ranks[seq[count - 1] + 1] * left_stride + last
            new = held_ranks[death + 1] * left_stride + last
            direct[plan.node(k, 0, count)] += left_table[new] - left_table[old]
    return _name_masses(plan, direct, key_weights), shape
