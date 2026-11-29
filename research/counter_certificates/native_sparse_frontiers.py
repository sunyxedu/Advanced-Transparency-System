"""Accumulate sparse explicit raw demand, switching to a dense sweep after sufficient work."""

from itertools import chain

from native_consistency_cache import coded
from native_explicit_frontiers import compile_explicit_frontiers
from packed_digit_runs import require
from rank_page_cover import split_size


def compile_sparse_frontiers(plan, batches, consistency=(), *, points=()):
    """Use the explicit compiler's job formats, returning only nonzero addresses and positions.

    All three input streams and each sorted batch of positions can be iterators.
    A literal probe counts one field per selected leaf, boundary, or RFC word.
    Once enough fields have been counted, the next job starts the dense sweep.
    """
    direct = {}
    returned = {}
    meta = dict(returned=returned, nonempty=0, fixed_outer=0, point_operands=0, consistency_operands=0)
    threshold = max(1, (plan.perfect_count + plan.spine_starts[-1]) // 4)

    def held_size(issue):
        if issue is None:
            return 0
        require(type(issue) is int and 0 <= issue < len(plan.dates), 'unknown held raw issue')
        return plan.dates[issue]

    def add(issue, start, width, weight):
        i = coded(plan, issue, start, width)
        direct[i] = direct.get(i, 0) + weight

    def compact(issue, positions, weight):
        n = held_size(issue)
        require(weight >= 0, 'negative raw frontier weight')

        def checked():
            previous = -1
            for position in positions:
                require(type(position) is int and previous < position < n,
                        'expected strictly increasing positions in the held raw prefix')
                yield position
                previous = position

        stream = checked()
        if not weight:
            for _ in stream:
                pass
            return 0
        target = next(stream, None)
        if target is None:
            return 0

        fields = 0
        pending = [(0, n)]
        while pending:
            start, width = pending.pop()
            if target is None or target >= start + width:
                add(issue, start, width, weight)
            elif width == 1:
                add(issue, start, width, weight)
                returned[start] = returned.get(start, 0) + weight
                target = next(stream, None)
            else:
                left = split_size(width)
                pending.append((start + left, width - left))
                pending.append((start, left))
                continue
            fields += 1
        meta['nonempty'] += weight
        meta['fixed_outer'] += (fields - 1) * weight
        return fields

    def path(issue, n, target, block, seed, weight):
        # For consistency the rightmost old leaf reaches exactly [old-block,old).
        # The verified old root supplies the seed when old is a power of two.
        start, width, fields = 0, n, 0
        while width != block:
            left = split_size(width)
            if target < start + left:
                add(issue, start + left, width - left, weight)
                width = left
            else:
                add(issue, start, left, weight)
                start += left
                width -= left
            fields += 1
        if seed:
            add(issue, start, width, weight)
            fields += 1
        return fields

    def point(issue, position, weight):
        n = held_size(issue)
        require(type(position) is int and 0 <= position < n and weight >= 0,
                'invalid raw point position or weight')
        fields = path(issue, n, position, 1, False, weight) if weight else 0
        meta['point_operands'] += fields * weight
        return fields

    def extension(old, issue, weight):
        n = held_size(issue)
        require(type(old) is int and 0 <= old <= n and weight >= 0,
                'invalid old raw size or consistency weight')
        if not weight or old == 0 or old == n:
            return 0
        block = old & -old
        fields = path(issue, n, old - 1, block, block != old, weight)
        meta['consistency_operands'] += fields * weight
        return fields

    fields = 0
    streams = [iter(batches), iter(points), iter(consistency)]
    for i, run in enumerate((compact, point, extension)):
        for row in streams[i]:
            if fields >= threshold:
                # This is the first unprocessed row. Keep it with its own input
                # stream; earlier groups are exhausted and no job is replayed.
                streams[i] = chain((row,), streams[i])
                tail, stats = compile_explicit_frontiers(plan, streams[0], streams[2], points=streams[1])
                for address, value in enumerate(tail):
                    if value:
                        direct[address] = direct.get(address, 0) + value
                for position, value in enumerate(stats['returned']):
                    if value:
                        returned[position] = returned.get(position, 0) + value
                for name in ('nonempty', 'fixed_outer', 'point_operands', 'consistency_operands'):
                    meta[name] += stats[name]
                return direct, meta
            fields += run(*row)
    return direct, meta
