"""Cap work on two real query trees by their independent canonical posting-block bank."""

from collections import Counter

from ordered_catalog_splice import aligned_end, assemble, parent
from packed_digit_runs import require
from posting_block_catalog import Cell, rank_order


def bank(left, right, stats, save=None):
    """Merge two sorted per-key block lists and carry equal aligned siblings."""
    a = b = 0
    pieces = []
    stats["bank_entries_read"] += len(left) + len(right)
    while a < len(left) or b < len(right):
        if a < len(left) and b < len(right):
            stats["bank_order_comparisons"] += 1
            take_left = rank_order(left[a]) < rank_order(right[b])
        else:
            take_left = a < len(left)
        if take_left:
            start,node = left[a]
            a += 1
        else:
            start,node = right[b]
            b += 1
        key = node.head.lo[0]
        while pieces:
            before,sibling = pieces[-1]
            width = node.head.n
            if (sibling.head.lo[0] != key or sibling.head.n != width or before+width != start
                    or before % (2*width)):
                break
            pieces.pop()
            start,node = before,parent(sibling,node)
            stats["bank_joins"] += 1
            if save is not None: save(node)
        pieces.append((start,node))
    return pieces


def bounded_coarsest(left, right, cap, stats):
    """Read at most cap actual query-tree nodes before switching to the bank."""
    stacks = [[left],[right]]
    used = 2
    pieces = []
    while all(stacks):
        a,b = (q[-1].head for q in stacks)
        stats["coarsest_order_comparisons"] += 1
        require(a.lo != b.lo,"duplicate source coordinate")
        side = int(a.lo > b.lo)
        q = stacks[side]
        node = q.pop()
        if node.head.hi < stacks[1-side][-1].head.lo:
            pieces.append(node)
        else:
            if used+2 > cap:
                stats["coarsest_node_reads"] += used
                return None
            require(node.left is not None and node.right is not None,"unresolved native range")
            q.extend((node.right,node.left))
            used += 2
    stats["coarsest_node_reads"] += used
    for remaining in stacks:
        pieces.extend(reversed(remaining))
    return pieces


def one_cut(pieces, height, stats):
    """Locate the first feasible single split, using exact prefix/suffix placements."""
    limit = 1 << height
    before = [0]
    for v in pieces:
        before.append(aligned_end(before[-1],v.head.height))
    if before[-1] <= limit: return pieces,0
    after = limit
    best = None
    for i in reversed(range(len(pieces))):
        node = pieces[i]
        if node.left is not None and after >= 0:
            stats["one_split_child_reads"] += 2
            end = aligned_end(aligned_end(before[i],node.left.head.height),node.right.head.height)
            if end <= after:
                best = i
        h = node.head.height
        after = ((after >> h)-1) << h
    if best is None: return None,0
    v = pieces[best]
    return [*pieces[:best],v.left,v.right,*pieces[best+1:]],1


def combine(left, right, stats, save=None):
    base = len(left.pieces) + len(right.pieces)
    blocks = bank(left.pieces,right.pieces,stats,save)
    size = left.root.head.n + right.root.head.n
    cap = (size-1).bit_length()+1
    f = len(blocks)
    stats["canonical_query_join_budget"] += f-1
    native = bounded_coarsest(left.root,right.root,2*base-2,stats)
    chosen = None
    if native is None:
        mode = "budget_fallback"
    elif len(native) > f:
        mode = "count_fallback"
    else:
        end = 0
        for v in native:
            end = aligned_end(end,v.head.height)
        if end <= 1 << cap:
            chosen = native
            mode = "coarsest"
        elif len(native) == f:
            mode = "height_budget_fallback"
        else:
            chosen,extra = one_cut(native,cap,stats)
            mode = "one_split" if extra else "no_single_split_fallback"
    if chosen is None:
        chosen = [v for _,v in blocks]
    root = assemble(chosen)
    require(len(chosen) <= f and root.head.n == size and root.head.height <= cap,
            "violated connector or search-height guarantee")
    stats["merge_count"] += 1
    stats[mode] += 1
    stats["query_joins"] += len(chosen)-1
    return Cell(root,blocks)


def advance(peaks, counts, incoming, stats=None, *, save=None, finished=None):
    stats = Counter() if stats is None else stats
    peaks = list(peaks)
    for node in incoming:
        key = node.head.lo[0]
        require(node.head.n==1,"expected authorized occurrence")
        rank = counts[key]
        counts[key] += 1
        cell = Cell(node,[(rank,node)])
        while peaks and peaks[-1].root.head.n == cell.root.head.n:
            cell = combine(peaks.pop(),cell,stats,save)
            if finished is not None: finished(cell)
        peaks.append(cell)
    return peaks,stats
