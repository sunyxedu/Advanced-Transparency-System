"""Repartition complete authenticated posting trees at original positions without rerunning the mapper."""

import nested_postings as history
from packed_digit_runs import require


def _packets(base, count, stride, rows, ref_of, children, combine):
    require(type(base) is int and type(count) is int and type(stride) is int and 0 <= base
            and 0 < count <= 1 << 20 and base + count < 1 << 64 and 0 < stride <= 1 << 32,
            "invalid original refinement interval")
    packets = [[] for _ in range((count+stride-1)//stride)]
    seen = set()
    for key, head in rows:
        require(type(key) is int and 0 <= key < 1 << 256 and key not in seen, "repeated source route")
        seen.add(key)
        origin = ref_of(head)
        origin.encode()
        require(base <= origin.first <= origin.last < base+count, "posting outside source interval")
        stack = [head]
        previous, size, peaks = None, 0, []
        while stack:
            node = stack.pop()
            ref = ref_of(node)
            bucket = (ref.first-base)//stride
            if bucket != (ref.last-base)//stride:
                left, right = children(node)
                require(history.join(ref_of(left),ref_of(right)) == ref, "unbound source refinement")
                stack.extend((right,left))
                continue
            if previous is not None and previous != bucket:
                require(previous < bucket, "out-of-order source refinement")
                packets[previous].append((key,history.fold(peaks,combine)))
                size,peaks = 0,[]
            history.carry(size,peaks,node,combine)
            size += 1
            previous = bucket
        packets[previous].append((key,history.fold(peaks,combine)))
    return packets


def open_packets(base, count, stride, rows):
    openings = []
    def split(node):
        require(node.children is not None, "missing crossing posting node")
        left,right = node.children
        openings.append((left.ref,right.ref))
        return left,right
    return _packets(base,count,stride,rows,lambda n:n.ref,split,history.Node.branch),tuple(openings)


def verify_packets(base, count, stride, rows, proof):
    require(type(proof) is tuple, "invalid refinement openings")
    it = iter(proof)
    def split(_):
        pair = next(it,None)
        require(type(pair) is tuple and len(pair)==2 and all(type(h) is history.Ref for h in pair),
                "missing two source children")
        return pair
    result = _packets(base,count,stride,rows,lambda h:h,split,history.join)
    sentinel=object()
    require(next(it,sentinel) is sentinel, "unused source refinement evidence")
    return result
