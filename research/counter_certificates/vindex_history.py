"""Extract historical position proofs from unmodified VIndex /values pages."""

from base64 import b64decode, b64encode
from dataclasses import dataclass

from ct_cold_disclosure import TreeHash, visit as visit_rfc
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import verify_consistency


U64 = 1 << 64
HEADER = b'c2sp.org/tlog-vindex-values@v1'
LEFT, OPEN, RIGHT, JOIN = range(4)


def uint(value):
    return type(value) is int and 0 <= value < U64


def digest(value):
    return type(value) is bytes and len(value) == 32


def leaf(position):
    return TreeHash.leaf(position.to_bytes(8, 'big'))


def decimal(field):
    require(0 < len(field) <= 20 and field.isdigit() and
            (len(field) == 1 or field[0] != ord('0')), 'noncanonical unsigned decimal')
    value = int(field)
    require(uint(value), 'decimal outside u64')
    return value


def fold(peaks):
    require(peaks, 'empty peak list')
    result = peaks[-1]
    for item in reversed(peaks[:-1]):
        result = TreeHash.join(item, result)
    return result


@dataclass(frozen=True)
class Page:
    preceding: int
    peaks: tuple
    positions: tuple

    @classmethod
    def parse(cls, body, start, cutoff):
        require(type(body) is bytes and body.endswith(b'\n'), 'invalid page framing')
        head, marker, rows = body[:-1].partition(b'\n\n')
        header = head.split(b'\n')
        prefix = b'preceding '
        require(marker and len(header) >= 2 and header[0] == HEADER and header[1].startswith(prefix),
                'invalid value-log page header')
        preceding = decimal(header[1][len(prefix):])
        require(len(header) == 2 + preceding.bit_count(), 'invalid compact range size')
        peaks = []
        for item in header[2:]:
            require(len(item) == 44, 'invalid encoded digest length')
            value = b64decode(item, validate=True)
            require(digest(value) and b64encode(value) == item, 'noncanonical digest')
            peaks.append(value)
        positions = tuple(decimal(field) for field in rows.split(b'\n'))
        require(start + preceding <= positions[0] and positions[-1] < cutoff and
                all(a < b for a, b in zip(positions, positions[1:])), 'invalid page positions')
        return cls(preceding, tuple(peaks), positions)

    @property
    def end(self):
        return self.preceding + len(self.positions)

    def frontier(self, end):
        """Return the prefix peaks and all nodes closed by its last supplied leaf."""
        require(self.preceding <= end <= self.end, 'page does not cover prefix')
        peaks, last = list(self.peaks), []
        for count in range(self.preceding, end):
            node = leaf(self.positions[count - self.preceding])
            carries = count
            last = [node]
            while carries & 1:
                node = TreeHash.join(peaks.pop(), node)
                last.append(node)
                carries >>= 1
            peaks.append(node)
        return peaks, last


@dataclass(frozen=True)
class Opening:
    before: int | None
    hits: tuple
    after: int | None
    hidden: tuple
    ops: bytes


def window(start, end, low, high, latest):
    require(all(uint(x) for x in (start, end, low, high)) and start <= low <= high <= end
            and type(latest) is bool, 'query outside indexed source window')


def verify_positions(value_root, start, end, low, high, latest, opening):
    """value_root (None for absence), coverage and key must come from an authenticated map lookup."""
    return verify_ordered_window(value_root, start, end, low, high, latest, opening, leaf)


def verify_ordered_window(value_root, start, end, low, high, latest, opening, hash_position):
    """Check an ordered posting tree using its configured leaf commitment."""
    window(start, end, low, high, latest)
    if value_root is None:
        require(opening is None, 'unexpected proof for absent map key')
        return ()
    require(digest(value_root) and type(opening) is Opening and start < end, 'missing posting opening')
    before, hits, after = opening.before, opening.hits, opening.after
    lower = high if latest else low
    require(before is None or (uint(before) and start <= before < lower), 'invalid predecessor')
    require(after is None or (uint(after) and high <= after < end), 'invalid successor')
    require(type(hits) is tuple and len(hits) <= high - lower and all(
        uint(p) and lower <= p < high for p in hits) and all(a < b for a, b in zip(hits, hits[1:])),
        'invalid exposed interval')
    opened = (() if before is None else (before,)) + hits + (() if after is None else (after,))
    require(opened and type(opening.hidden) is tuple and len(opening.hidden) <= 2 * (end-start).bit_length()
            and type(opening.ops) is bytes and len(opening.ops) == 2*(len(opened)+len(opening.hidden))-1,
            'invalid proof dimensions')
    stack = []
    used = shown = 0
    previous = LEFT
    for op in opening.ops:
        if op == JOIN:
            require(len(stack) >= 2, 'missing children')
            right = stack.pop()
            stack[-1] = TreeHash.join(stack[-1], right)
        else:
            require(previous <= op <= RIGHT, 'disclosures must be contiguous')
            previous = op
            if op == OPEN:
                require(shown < len(opened), 'extra disclosed leaf')
                stack.append(hash_position(opened[shown]))
                shown += 1
            else:
                require((before is not None if op == LEFT else after is not None)
                        and used < len(opening.hidden) and digest(opening.hidden[used]), 'unbounded opaque subtree')
                stack.append(opening.hidden[used])
                used += 1
    require(stack == [value_root] and shown == len(opened) and used == len(opening.hidden), 'posting root mismatch')
    if latest:
        return (before,) if before is not None and before >= low else ()
    return hits


def peak_nodes(count, peaks):
    base = 0
    for height in range(count.bit_length()-1, -1, -1):
        size = 1 << height
        if count & size:
            yield base, size, next(peaks)
            base += size


class Gateway:
    """fetch(cutoff) returns upstream bytes or None for HTTP 404, for one fixed key."""

    def __init__(self, fetch, start, end, value_root):
        require(uint(start) and uint(end) and start < end and digest(value_root), 'present value-log anchor')
        self.fetch = fetch
        self.start, self.end, self.root = start, end, value_root

    def page(self, cutoff):
        """Parse an upstream response. Its claimed rank is only a navigation hint."""
        require(self.start <= cutoff <= self.end, 'cutoff outside anchored input')
        body = self.fetch(cutoff) if cutoff > self.start else None
        return None if body is None else Page.parse(body, self.start, cutoff)

    def page_containing(self, rank, known=()):
        """Locate a claimed posting rank using the unmodified numeric cutoff endpoint."""
        for page in known:
            if page is not None and page.preceding <= rank < page.end:
                return page
        low, high = self.start+1, self.end
        while low <= high:
            mid = (low+high)//2
            page = self.page(mid)
            if page is None or page.end <= rank:
                low = mid+1
            elif page.preceding > rank:
                high = mid-1
            else:
                return page
        raise ValueError('page search did not locate posting')

    def _positions(self, left, right, known):
        page = self.page_containing(right-1, known)
        chunks = []
        while right > left:
            require(page is not None and page.preceding < right <= page.end, 'discontinuous posting pages')
            first = max(left, page.preceding)
            chunks.append(page.positions[first-page.preceding:right-page.preceding])
            right = first
            if right > left:
                page = self.page(page.positions[0])
                require(page is not None and page.end == right, 'wrong backward page boundary')
        return tuple(p for chunk in reversed(chunks) for p in chunk)

    def prove(self, low, high, latest=False):
        window(self.start, self.end, low, high, latest)
        head = self.page(self.end)
        require(head is not None, 'missing authentic head page')
        count = head.end
        peaks, _ = head.frontier(count)
        require(fold(peaks) == self.root, 'incorrect head root')
        upper = head if high == self.end else self.page(high)
        lower = upper if latest or low == high else self.page(low)
        first = 0 if lower is None else lower.end
        stop = 0 if upper is None else upper.end
        require(0 <= first <= stop <= count, 'inconsistent rank hints')
        left = first-int(first > 0)
        right = stop+int(stop < count)
        known = (lower, upper, head)
        rows = self._positions(left, right, known)
        before = rows[0] if first > 0 else None
        after = rows[-1] if stop < count else None
        hits = rows[first-left:stop-left]

        # Only right-edge subtrees can be incomplete. All of them are suffixes
        # of this same global list of perfect mountains.
        nodes = {}
        suffix = None
        for base, size, node in reversed(tuple(peak_nodes(count, iter(peaks)))):
            nodes[base, size] = node
            suffix = node if suffix is None else TreeHash.join(node, suffix)
            nodes[base, count-base] = suffix
        if left:
            require(lower is not None and lower.preceding <= left <= lower.end, 'missing left boundary page')
            prefix, _ = lower.frontier(left)
            for base, size, node in peak_nodes(left, iter(prefix)):
                nodes[base, size] = node

        hidden, ops = [], bytearray()
        def visit(base, size):
            end = base+size
            if end <= left or right <= base:
                node = nodes.get((base, size))
                if node is None:
                    require(size & (size-1) == 0 and end % size == 0, 'unexpected nonperfect subtree')
                    page = self.page_containing(end-1, known)
                    _, closed = page.frontier(end)
                    node = closed[size.bit_length()-1]
                hidden.append(node)
                ops.append(LEFT if end <= left else RIGHT)
            elif size == 1:
                ops.append(OPEN)
            else:
                split = split_size(size)
                visit(base, split)
                visit(base+split, size-split)
                ops.append(JOIN)

        visit(0, count)
        proof = Opening(before, hits, after, tuple(hidden), bytes(ops))
        verify_positions(self.root, self.start, self.end, low, high, latest, proof)
        return proof


def verify_at_checkpoint(value_root, indexed_from, indexed_size, indexed_root, pin, original,
                         low, high, latest, opening, consistency, records, siblings):
    """Inputs include a policy-verified VIndex lookup and an independently verified original CT checkpoint."""
    require(uint(pin) and uint(high) and high <= pin, 'query extends beyond original CT checkpoint')
    verify_consistency(pin, indexed_size, original, indexed_root, consistency)
    positions = verify_positions(value_root, indexed_from, indexed_size, low, high, latest, opening)
    return verify_raw_records(pin, original, positions, records, siblings)


def verify_raw_records(pin, original, positions, records, siblings):
    """positions are the authenticated increasing source ordinals in the query's original prefix."""
    require(type(records) is tuple and len(positions) == len(records) and type(siblings) is tuple,
            'incomplete original records')
    if not positions:
        require(not siblings, 'trailing raw opening')
        return ()
    hashes, bodies = iter(siblings), iter(records)
    def outside(start, size):
        item = next(hashes, None)
        require(digest(item), 'missing raw sibling')
        return item
    def inside(index):
        item = next(bodies, None)
        require(type(item) is bytes, 'invalid raw record')
        return TreeHash.leaf(item)
    spans = [(p, p+1) for p in positions]
    root = visit_rfc(pin, spans, outside, inside, TreeHash.join)
    sentinel = object()
    require(root == original and next(hashes, sentinel) is sentinel, 'original CT inclusion mismatch')
    return tuple(zip(positions, records))
