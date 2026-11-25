"""Flat native catalogues with per-key aligned posting blocks and at most one extra level of search."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from heapq import merge
from itertools import groupby

from catalog_splice_epoch import peak_sizes, untouched
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import _decode, _encode, digest
from ordered_catalog_splice import aligned_end, assemble, parent
from packed_digit_runs import require
from rfc_source_batch import aligned_widths


@dataclass(slots=True)
class Cell:
    root: object
    pieces: list


def rank_order(piece):
    return piece[1].head.lo[0],piece[0]


def retained_parts(left,right,blocks):
    """Reuse an old upper subtree only when its children span whole consecutive new posting blocks."""
    by_digest = {node.head.digest:i for i,node in enumerate(blocks)}
    all_nodes,perfect = {},{}
    for cell in (left,right):
        stops = {node.head.digest for _,node in cell.pieces}
        def walk(v):
            if v.head.digest in stops:
                at = by_digest.get(v.head.digest)
                return None if at is None else (at,at+1)
            a,b = walk(v.left),walk(v.right)
            if a is None or b is None or a[1] != b[0]:
                return None
            interval = (a[0],b[1])
            # Traversal is postorder so the last interval at each start is the longest.
            all_nodes[interval[0]] = (interval[1],v)
            if v.head.n & (v.head.n-1) == 0 and v.head.height == v.head.n.bit_length()-1:
                perfect[interval[0]] = (interval[1],v)
            return interval
        walk(cell.root)
    def select(candidates):
        out = []
        i = 0
        while i < len(blocks):
            stop,node = candidates.get(i,(i+1,blocks[i]))
            out.append(node)
            i = stop
        return out
    chosen = select(all_nodes)
    extent = 0
    for node in chosen:
        extent = aligned_end(extent,node.head.height)
    size = left.root.head.n+right.root.head.n
    if (extent-1).bit_length() <= (size-1).bit_length()+1:
        return chosen
    return select(perfect)


def combine(left,right,*,reuse=False):
    pieces = []
    joins = 0
    for start,node in merge(left.pieces,right.pieces,key=rank_order):
        key = node.head.lo[0]
        while pieces:
            prior,sibling = pieces[-1]
            width = node.head.n
            if (sibling.head.lo[0] != key or sibling.head.n != width or
                    prior+width != start or prior % (2*width)):
                break
            pieces.pop()
            start,node = prior,parent(sibling,node)
            joins += 1
        pieces.append((start,node))
    blocks = [node for _,node in pieces]
    top = retained_parts(left,right,blocks) if reuse else blocks
    root = assemble(top)
    require(root.head.height <= (root.head.n-1).bit_length()+1,'posting assembly exceeded its height bound')
    return Cell(root,pieces),joins,len(top)-1


def advance(peaks,counts,incoming,finished=None,*,reuse=False):
    """Return the new fringe and increments without modifying the holder's old key counts."""
    peaks = list(peaks)
    added = Counter()
    pure = top = read_pieces = 0
    for v in incoming:
        key = v.head.lo[0]
        require(v.head.n == 1,'expected a source-authorized occurrence')
        rank = counts.get(key,0)+added[key]
        added[key] += 1
        cur = Cell(v,[(rank,v)])
        while peaks and peaks[-1].root.head.n == cur.root.head.n:
            left = peaks.pop()
            read_pieces += len(left.pieces)+len(cur.pieces)
            cur,joins,upper = combine(left,cur,reuse=reuse)
            pure += joins
            top += upper
            if finished is not None:
                finished(cur)
        peaks.append(cur)
    return peaks,added,dict(aligned_joins=pure,assembly_joins=top,scanned_pieces=read_pieces)


def old_cut(active):
    if not active:
        return b''
    return _encode([cell.root for cell in active],{v for cell in active for _,v in cell.pieces})


def recover(sizes,old,counts,*,reuse=False):
    before = {}
    for _,parts in old:
        for v in parts:
            h = v.head
            key = h.lo[0]
            require(key == h.hi[0] and h.n & (h.n-1) == 0 and h.height == h.n.bit_length()-1,
                    'old block is not a perfect single-key subtree')
            before[key] = before.get(key,counts.get(key,0))-h.n
            require(before[key] >= 0,'claimed pieces exceed the previously authenticated key count')
    cells = []
    for size,(root,parts) in zip(sizes,old,strict=True):
        require(root.head.n == size,'old peak has wrong temporal width')
        pieces = []
        for key,items in groupby(parts,key=lambda v:v.head.lo[0]):
            items = list(items)
            start = before[key]
            end = start+sum(v.head.n for v in items)
            require([v.head.n for v in items] == list(aligned_widths(start,end)),
                    'old cut is not the maximal cover at the authenticated posting phase')
            for v in items:
                pieces.append((start,v))
                start += v.head.n
            before[key] = end
        if not reuse:
            require(digest(assemble(parts)) == digest(root),'different earlier posting-block tree shape')
        cells.append(Cell(root,pieces))
    return cells


def open_old(pins,packet):
    if pins:
        return _decode(pins,packet)
    require(not packet,'surplus old posting block opening')
    return []


def verify_epoch(n,pins,counts,incoming,packet,claimed,*,reuse=False):
    """A sequential auditor retains cumulative key counts authenticated from the source since genesis."""
    sizes = peak_sizes(n)
    require(len(pins) == len(sizes),'incomplete previously held catalogue fringe')
    keep = untouched(n,len(incoming))
    active = recover(sizes[keep:],open_old(pins[keep:],packet),counts,reuse=reuse)
    suffix,added,work = advance(active,counts,incoming,reuse=reuse)
    roots = [*pins[:keep],*[digest(v.root) for v in suffix]]
    require(roots == claimed and sizes[:keep]+[v.root.head.n for v in suffix] == peak_sizes(n+len(incoming)),
            'different proposed root or temporal peak population')
    return roots,added,work


def intersects(h,keys):
    i = bisect_left(keys,h.lo[0])
    return i < len(keys) and keys[i] <= h.hi[0]


def count_cut(cells,keys):
    if not cells or not keys:
        return b''
    roots = [v.root for v in cells]
    stack,stops = list(roots),set()
    while stack:
        v = stack.pop()
        h = v.head
        if h.lo[0] == h.hi[0] or not intersects(h,keys):
            stops.add(v)
        else:
            stack.extend((v.left,v.right))
    return _encode(roots,stops)


def prove_from_roots(old,incoming):
    n = sum(v.root.head.n for v in old)
    keep = untouched(n,len(incoming))
    prior,active = old[:keep],old[keep:]
    keys = {v.head.lo[0] for v in incoming}
    keys.update(v.head.lo[0] for c in active for _,v in c.pieces)
    return encode([b'CATphase1',old_cut(active),count_cut(prior,sorted(keys))])


def from_roots(n,pins,incoming,packet):
    """Authenticate global posting phases using only the previously accepted chronological peak digests."""
    tag,tail,guard = decode(packet)
    sizes = peak_sizes(n)
    require(tag == b'CATphase1' and len(sizes) == len(pins),'unknown cold phase opening')
    keep = untouched(n,len(incoming))
    old = open_old(pins[keep:],tail)
    counts = Counter()
    for _,pieces in old:
        for v in pieces:
            counts[v.head.lo[0]] += v.head.n
    keys = sorted(set(counts)|{v.head.lo[0] for v in incoming})
    if keys:
        for _,parts in open_old(pins[:keep],guard):
            for v in parts:
                h = v.head
                if intersects(h,keys):
                    require(h.lo[0] == h.hi[0],'rank of a required key remained hidden in the prior prefix')
                    counts[h.lo[0]] += h.n
    else:
        require(not guard,'unnecessary prior-key rank proof')
    active = recover(sizes[keep:],old,counts,reuse=True)
    suffix,_,work = advance(active,counts,incoming,reuse=True)
    require(sizes[:keep]+[v.root.head.n for v in suffix] == peak_sizes(n+len(incoming)),'wrong new widths')
    return [*pins[:keep],*[v.root.head.digest for v in suffix]],work
