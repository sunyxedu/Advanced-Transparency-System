"""Exact bounded-worker scheduling when a cold archive sends each distinct page body only once."""

from bisect import bisect_right
from dataclasses import dataclass

from packed_digit_runs import require
from scoped_parallel_partition import _limits, history


@dataclass(frozen=True)
class ContentPlan:
    cuts: tuple
    initial_contents: int
    extra_contents: int
    disjoint_colors: int
    states_examined: int


def cut_masks(rows):
    spans, initial, _ = history(rows)
    known = set(initial.values())
    by_color = {}
    for birth, last, value in spans:
        if value not in known:
            by_color.setdefault(value, []).append((birth, last))
    starts, ends = [0]*(len(rows)+1), [0]*(len(rows)+1)
    disjoint = 0
    for label, pieces in enumerate(by_color.values()):
        mask = 1 << label
        intervals = []
        for p, u in sorted(pieces):
            if intervals and p <= intervals[-1][1]:
                intervals[-1] = intervals[-1][0], max(u, intervals[-1][1])
            else:
                intervals.append((p, u))
        disjoint += len(intervals) > 1
        for p, u in intervals:
            starts[p] |= mask
            ends[u] |= mask
    active = 0
    masks = []
    for start, end in zip(starts, ends, strict=True):
        active = (active & ~end) | start
        masks.append(active)
    return masks, len(known), disjoint


def content_partition(rows, cycles, *, max_cycles, max_pages, max_groups):
    """Enumerate only feasible cut sequences; prune using exact suffix capacities and content dominance."""
    require(type(max_groups) is int and max_groups >= 0, "invalid worker count")
    masks, initial, disjoint = cut_masks(rows)
    left = _limits(rows, cycles, max_cycles, max_pages)
    k = len(rows)
    if not k:
        return ContentPlan((), 0, 0, 0, 1)
    right = [bisect_right(left, x)-1 for x in range(k)] + [k]
    needed = [0]*(k+1)
    for x in reversed(range(k)):
        needed[x] = 1 + needed[right[x]]
    require(needed[0] <= max_groups, "not enough workers to cover the frame")

    # A complete greedy partition is an initial feasible upper bound.
    x = charged = 0
    greedy = []
    while x < k:
        x = right[x]
        greedy.append(x)
        charged |= masks[x]
    best, best_cuts = (charged.bit_count(), len(greedy)), tuple(greedy)
    furthest = [{} for _ in range(min(max_groups, k)+1)]
    examined = 0
    # Use a stack to support long legal frames even when there is only one cut per group.
    pending = [(0, 0, ())]
    while pending:
        x, already, cuts = pending.pop()
        examined += 1
        depth = len(cuts)
        lower = already.bit_count(), depth + needed[x]
        if lower >= best or depth + needed[x] > max_groups:
            continue
        if right[x] == k:
            best, best_cuts = (lower[0], depth + 1), (*cuts, k)
            continue
        if furthest[depth].get(already, -1) >= x:
            continue
        furthest[depth][already] = x

        candidates = []
        for y in range(right[x], x, -1):
            if depth+1+needed[y] > max_groups:
                break
            union = already | masks[y]
            bound = union.bit_count(), depth+1+needed[y]
            if bound >= best:
                continue
            candidates.append((bound, y, union))
        # For the same paid contents the later cut can simulate the earlier one's suffix.
        for_mask = {}
        for bound, y, union in candidates:
            for_mask.setdefault(union, (bound, y))
        for union, (_, y) in sorted(for_mask.items(), key=lambda item: item[1], reverse=True):
            pending.append((y, union, (*cuts, y)))
    return ContentPlan(best_cuts, initial, best[0], disjoint, examined)
