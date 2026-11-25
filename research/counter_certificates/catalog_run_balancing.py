"""Split AVL inputs at a balanced hierarchy of run boundaries, then join the resulting ordered runs."""

from grouped_catalog_control import avl_join, split
from ordered_catalog_splice import coarsest, parent
from packed_digit_runs import require


def append_run(runs, side, node):
    if runs and runs[-1][0] == side:
        runs[-1] = side,node.head.hi
    else:
        runs.append((side,node.head.hi))


def partition(root, ends, read, join):
    """Divide by the median requested boundary, independent of input subtree sizes."""
    output = []
    stack = [(root,0,len(ends))]
    while stack:
        node,first,last = stack.pop()
        if last == first+1:
            require(node is not None and node.head.hi == ends[first], 'incomplete ordered run partition')
            output.append(node)
        else:
            mid = (first+last)//2
            a,b = split(node,ends[mid-1],read,join)
            require(a is not None and b is not None, 'empty run at a certified separator')
            stack.extend(((b,mid,last),(a,first,mid)))
    return output


def join_runs(ordered,read,join):
    while len(ordered) > 1:
        result = [avl_join(a,b,read,join) for a,b in zip(ordered[::2],ordered[1::2])]
        if len(ordered)%2:
            result.append(ordered[-1])
        ordered = result
    return ordered[0]


def avl_batched(left,right,read=None,join=parent):
    pieces = coarsest(left,right,on_split=read)
    runs = []
    for side,v in pieces:
        append_run(runs,side,v)
    sources = [iter(partition(v,[end for i,end in runs if i == side],read,join))
               for side,v in enumerate((left,right))]
    return join_runs([next(sources[i]) for i,_ in runs],read,join)


def many(old,fresh,pieces,read,join):
    """Fresh rows contribute singleton costs once and use a balanced per-run build."""
    from collections import defaultdict
    from ordered_catalog_splice import balanced
    runs = []
    ends = defaultdict(list)
    for side,v in pieces:
        append_run(runs,side,v)
    for side,end in runs:
        ends[side].append(end)
    streams = [iter(partition(v,ends[side],read,join)) for side,v in enumerate(old)]
    group = []
    fresh_roots = []
    target = iter(ends[len(old)])
    end = next(target,None)
    for v in fresh:
        group.append(v)
        if v.head.hi == end:
            fresh_roots.append(balanced(group))
            group = []
            end = next(target,None)
    require(not group and end is None, 'incomplete authenticated fresh rows')
    streams.append(iter(fresh_roots))
    return join_runs([next(streams[i]) for i,_ in runs],read,join),len(fresh)-len(fresh_roots)
