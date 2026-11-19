"""RFC 9162 consistency and complete time-bounded openings of a certified catalog."""

from bisect import bisect_left
from dataclasses import dataclass

from ct_cold_disclosure import TreeHash, visit
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_argument import CatalogHash, MAX_BYTES, Row, Statement, digest32


def inclusion_path(cut, position):
    """RFC 9162 section 2.1.3, bottom-up path at the requested original tree size."""
    require(type(position) is int and 0 <= position < cut.n, "invalid original position")
    first, size, siblings = 0, cut.n, []
    while size > 1:
        left = split_size(size)
        if position < first+left:
            siblings.append(cut.subroot(first+left,size-left))
            size = left
        else:
            siblings.append(cut.subroot(first,left))
            first, size = first+left, size-left
    return tuple(reversed(siblings))


def inclusion_root(size, position, leaf, path):
    require(type(size) is int and type(position) is int and 0 <= position < size < 1 << 64
            and digest32(leaf) and type(path) is tuple and all(map(digest32,path)),
            "invalid original inclusion")
    sides = []
    while size > 1:
        left = split_size(size)
        right = position >= left
        sides.append(right)
        if right:
            size, position = size-left, position-left
        else:
            size = left
    require(len(sides) == len(path), "wrong original inclusion length")
    for right,sibling in zip(reversed(sides),path,strict=True):
        leaf = TreeHash.join(sibling,leaf) if right else TreeHash.join(leaf,sibling)
    return leaf


def verify_inclusion(size, position, leaf, root, path):
    require(digest32(root) and inclusion_root(size,position,leaf,path)==root, "wrong original inclusion root")


def consistency_path(cut, first):
    """RFC 9162 section 2.1.4.1, using the retained subtree archive."""
    require(type(first) is int and 0 <= first <= cut.n, 'prefix size')
    if first == 0 or first == cut.n:
        return ()
    start, size, rest, known = 0, cut.n, first, True
    siblings = []
    while rest != size:
        k = split_size(size)
        if rest <= k:
            siblings.append(cut.subroot(start+k, size-k))
            size = k
        else:
            siblings.append(cut.subroot(start, k))
            start, size, rest, known = start+k, size-k, rest-k, False
    if not known:
        siblings.append(cut.subroot(start, size))
    return tuple(reversed(siblings))


def verify_consistency(first, second, old, new, path):
    require(type(first) is int and type(second) is int and 0 <= first <= second < 2**64,
            'consistency sizes')
    require(digest32(old) and digest32(new) and type(path) is tuple
            and len(path) <= (second-1).bit_length()+1 and all(map(digest32, path)),
            'consistency encoding')
    if first == second:
        require(not path and old == new and (first or old == TreeHash.empty), 'equal-size root')
        return
    if not first:
        require(not path and old == TreeHash.empty, 'empty prefix')
        return
    require(path, 'missing consistency path')
    nodes = iter(path)
    f, s = first-1, second-1
    while f & 1:
        f >>= 1
        s >>= 1
    left = right = old if first & (first-1) == 0 else next(nodes)
    for node in nodes:
        require(s, 'extra consistency node')
        if f & 1 or f == s:
            left = TreeHash.join(node, left)
            right = TreeHash.join(node, right)
            while f and f & 1 == 0:
                f >>= 1
                s >>= 1
        else:
            right = TreeHash.join(right, node)
        f >>= 1
        s >>= 1
    require(s == 0 and left == old and right == new, 'RFC consistency root mismatch')


@dataclass(frozen=True)
class Query:
    key: int
    start: int
    stop: int
    latest: bool = False

    def validate(self, size):
        require(type(self.key) is int and 0 <= self.key < 2**32 and type(self.latest) is bool,
                'query key and mode')
        require(type(self.start) is int and type(self.stop) is int
                and 0 <= self.start <= self.stop <= size, 'query time range')


@dataclass(frozen=True)
class Opening:
    rank: int
    before: Row | None
    hits: tuple
    after: Row | None
    siblings: tuple
    records: tuple


def open_catalog(catalog, query):
    query.validate(catalog.statement.size)
    rows = catalog.rows
    lower = (query.key, query.start)
    upper = (query.key, query.stop)
    right = bisect_left(rows, upper, key=lambda row: row.order)
    left = right if query.latest else bisect_left(rows, lower, hi=right, key=lambda row: row.order)
    before = rows[left-1] if left else None
    after = rows[right] if right < len(rows) else None
    hits = tuple(rows[left:right])
    values = hits
    if query.latest and before is not None and before.order >= lower:
        values = (before,)
    siblings = []
    if rows:
        cut = catalog.tree.at(len(rows))
        start, stop = left - (before is not None), right + (after is not None)
        visit(len(rows), [(start, stop)], lambda i, n: siblings.append(cut.subroot(i, n)),
              lambda i: None, lambda a, b: None)
    return Opening(left, before, hits, after, tuple(siblings),
                   tuple(catalog.records[v.position] for v in values))


def verify_opening(claim, query, opening):
    """Verify against a Statement already bound to the raw root by its argument."""
    require(type(claim) is Statement and type(query) is Query and type(opening) is Opening,
            'catalog opening')
    claim.validate()
    query.validate(claim.size)
    o = opening
    require(type(o.rank) is int and type(o.hits) is tuple and type(o.records) is tuple
            and type(o.siblings) is tuple, 'window encoding')
    end = o.rank + len(o.hits)
    require(0 <= o.rank <= end <= claim.rows and (o.rank > 0) == (o.before is not None)
            and (end < claim.rows) == (o.after is not None), 'missing catalog boundary')
    start = o.rank - (o.before is not None)
    exposed = (() if o.before is None else (o.before,)) + o.hits + (() if o.after is None else (o.after,))
    for row in exposed:
        require(type(row) is Row and type(row.position) is int and 0 <= row.position < claim.size,
                'position outside run')
    if claim.rows:
        require(len(o.siblings) <= 2 * claim.rows.bit_length() and all(map(digest32, o.siblings)),
                'catalog frontier')
        siblings = iter(o.siblings)

        def outside(i, n):
            value = next(siblings, None)
            require(value is not None, 'short catalog frontier')
            return value

        root = visit(claim.rows, [(start, start+len(exposed))], outside,
                     lambda i: CatalogHash.leaf(exposed[i-start]), CatalogHash.join)
        require(next(siblings, None) is None and root == claim.catalog_root, 'catalog root mismatch')
    else:
        require(not o.siblings, 'unexpected empty-catalog frontier')
    lower, upper = (query.key, query.start), (query.key, query.stop)
    fence = upper if query.latest else lower
    require(o.before is None or o.before.order < fence, 'left boundary')
    require(o.after is None or upper <= o.after.order, 'right boundary')
    if query.latest:
        require(not o.hits, 'latest needs a predecessor opening')
        selected = (o.before,) if o.before is not None and o.before.order >= lower else ()
    else:
        require(all(lower <= row.order < upper for row in o.hits)
                and all(a.order < b.order for a, b in zip(o.hits, o.hits[1:])), 'history interior')
        selected = o.hits
    require(len(o.records) == len(selected), 'returned record count')
    for row, raw in zip(selected, o.records):
        require(type(raw) is bytes and len(raw) <= MAX_BYTES and TreeHash.leaf(raw) == row.raw_digest,
                'returned raw record digest')
    return tuple((row.position, raw) for row, raw in zip(selected, o.records))
