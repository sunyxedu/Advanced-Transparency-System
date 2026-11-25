"""Canonical Patricia and salted Cartesian unions of the same original ordered records."""

from functools import lru_cache
from hashlib import sha256

from ordered_catalog_splice import coarsest, coord_bytes, parent
from packed_digit_runs import require


@lru_cache(maxsize=32768)
def address(coordinate):
    k,p = coordinate
    prefix = bytearray(2*len(k)+1)
    prefix[:2*len(k):2] = b'\1'*len(k)
    prefix[1::2] = k
    return bytes(prefix)+p.to_bytes(8,'big')


def common(a,b):
    if a == b:
        return float('inf')
    a,b = address(a),address(b)
    for i,(x,y) in enumerate(zip(a,b)):
        if x != y:
            return 8*i+8-(x^y).bit_length()
    raise ValueError('distinct source coordinates share a complete escaped address')


def bit(c,i):
    return address(c)[i//8] >> (7-i%8) & 1


def children(v,read):
    require(v.left is not None and v.right is not None, 'missing authenticated native control branch')
    if read is not None:
        read(v)
    return v.left,v.right


def patricia(a,b,read,join=parent):
    tasks,results = [(a,b)],[]
    while tasks:
        a,b = tasks.pop()
        if a is None:
            right = results.pop()
            results[-1] = join(results[-1],right)
        elif b is None:
            results.append(a)
        else:
            x,y = a.head,b.head
            require(x.lo != y.lo, 'repeated source coordinate')
            pa,pb,p = common(x.lo,x.hi),common(y.lo,y.hi),common(x.lo,y.lo)
            if p < min(pa,pb):
                results.append(join(a,b) if x.lo < y.lo else join(b,a))
                continue
            tasks.append((None,None))
            if pa < pb:
                l,r = children(a,read)
                tasks.extend(((r,b),(l,None)) if bit(y.lo,pa) else ((r,None),(l,b)))
            elif pb < pa:
                l,r = children(b,read)
                tasks.extend(((a,r),(l,None)) if bit(x.lo,pb) else ((r,None),(a,l)))
            else:
                al,ar = children(a,read)
                bl,br = children(b,read)
                tasks.extend(((ar,br),(al,bl)))
    return results[0]


@lru_cache(maxsize=32768)
def priority(c):
    return sha256(b'ATS-cartesian-published-salt-v1\0'+coord_bytes(c)).digest(),c


def fresh_directory(ordered,mode,join=parent):
    require(ordered and mode in ('published-patricia','published-cartesian'), 'invalid fresh sorted run')
    nodes = []
    bounds = []
    previous = None
    for v in ordered:
        if previous is not None:
            key = common(previous,v.head.lo) if mode == 'published-patricia' else priority(v.head.lo)
            while bounds and bounds[-1] > key:
                b = nodes.pop()
                nodes[-1] = join(nodes[-1],b)
                bounds.pop()
            require(not bounds or bounds[-1] != key,'ambiguous native split in a sorted run')
            bounds.append(key)
        nodes.append(v)
        previous = v.head.lo
    while len(nodes) > 1:
        b = nodes.pop()
        nodes[-1] = join(nodes[-1],b)
    return nodes[0]


def cartesian(a,b,read,join=parent):
    pieces = coarsest(a,b,on_split=read)
    def boundary(v):
        if v.head.n == 1:
            return None
        return priority(children(v,read)[1].head.lo)
    def append(l,r):
        new = priority(r.head.lo)
        sides = []
        while True:
            x,y = boundary(l),boundary(r)
            if x is not None and x < new and (y is None or x < y):
                sides.append((True,l.left))
                l = l.right
            elif y is not None and y < new:
                sides.append((False,r.right))
                r = r.left
            else:
                break
        v = join(l,r)
        for before,node in reversed(sides):
            v = join(node,v) if before else join(v,node)
        return v
    stack = [v for _,v in pieces]
    # Combining neighbors in rounds avoids repeatedly walking a single growing left spine.
    while len(stack) > 1:
        joined = [append(l,r) for l,r in zip(stack[::2],stack[1::2])]
        if len(stack)%2:
            joined.append(stack[-1])
        stack = joined
    return stack[0]
