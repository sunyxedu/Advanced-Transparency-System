"""Count the original SHA and the actual positional public bridge commitment in a page of native spans."""

from dataclasses import dataclass
from itertools import accumulate
from math import inf

from packed_digit_runs import require


@dataclass(frozen=True)
class Page:
    private_blocks: int
    runs: int
    bridge_prefix: tuple

    @classmethod
    def from_records(cls, records):
        hidden = count = 0
        bridges = []
        for runs in records:
            end = None
            for start, size in runs:
                require(size > 0 and start >= 0 and (end is None or end < start), "invalid private source geometry")
                if end is not None:
                    bridges.append(start - end)
                end = start + size
                hidden += size
                count += 1
        require(count > 0, "actual page has no private runs")
        return cls(hidden, count, (0, *accumulate(sorted(bridges))))

    def price(self, merges):
        spans = self.runs - merges
        extra = self.bridge_prefix[merges]
        # 13 bytes page domain/count, 76 per span, 4 per private or visible run and 9 padding bytes.
        metadata = (22 + 72 * spans + 8 * self.runs + 63) // 64
        return self.private_blocks + 2 * extra + metadata


def _convolve(old, page):
    """Min-plus convolution; each eighth cost of the active page has nondecreasing finite differences."""
    limit = len(page.bridge_prefix) - 1
    length = len(old) + limit
    result = [inf] * length
    for residue in range(min(8, limit + 1)):
        group = [page.price(i) for i in range(residue, limit + 1, 8)]
        for previous in range(min(8, len(old))):
            prefix = old[previous::8]
            if not prefix:
                continue
            end = len(prefix) + len(group) - 1
            # Columns are positions in prefix. A convex group cost gives a Monge Toeplitz matrix
            # even with arbitrary costs in those columns; smallest minimizing columns never decrease.
            def minima(a, b, low, high):
                if a >= b:
                    return
                mid = (a + b) // 2
                first = max(low, mid - len(group) + 1)
                last = min(high, mid, len(prefix) - 1)
                value, at = min((prefix[j] + group[mid - j], j) for j in range(first, last + 1))
                index = previous + residue + 8 * mid
                result[index] = min(result[index], value)
                minima(a, mid, low, at)
                minima(mid + 1, b, at, high)
            minima(0, end, 0, len(prefix) - 1)
    return result


def all_prover_costs(pages):
    """For fixed nonempty pages containing whole records return exact counts indexed by number of merges."""
    if not pages:
        return [1]
    values = [2 * (len(pages) - 1)]
    for p in pages:
        values = _convolve(values, p)
    return values


def measured_pages(book):
    """Inspect the exact SpanBook whose pages may depend on its grouping and earlier cutoff calendar."""
    from raw_sha_opening import IV
    from struct import unpack_from
    previous = 0
    hidden = bridges = metadata = opened = 0
    measured = []
    for end in book.ends:
        terms = book.terms[previous:end]
        per_hidden = per_bridge = per_runs = 0
        for fact in terms:
            start, blocks, segments = unpack_from(">III", fact)
            assert segments > 0 and segments % 2 and (start > 0 or fact[12:44] == IV)
            at = 44
            count = 0
            for j in range(segments):
                amount, = unpack_from(">I", fact, at)
                at += 4
                count += amount
                if j % 2:
                    per_bridge += amount
                    at += 64 * amount
                else:
                    per_runs += 1
                    per_hidden += amount
            assert count == blocks and at + 32 == len(fact)
        spans = len(terms)
        meta = (22 + 72 * spans + 8 * per_runs + 63) // 64
        actual = (13 + sum(map(len, terms)) + 9 + 63) // 64
        assert actual == per_bridge + meta
        measured.append((spans, per_runs, per_hidden, per_bridge, actual))
        hidden += per_hidden
        bridges += per_bridge
        opened += spans
        metadata += meta
        previous = end
    outer = 2 * (len(measured) - 1) if measured else 1
    return dict(hidden=hidden, included_bridges=bridges, spans=opened, page_overhead_compressions=metadata,
                outer_compressions=outer, prover_sha=hidden + 2 * bridges + metadata + outer,
                reader_over_full_sha_all_partial=metadata + outer - hidden, after_state_bytes=32 * opened,
                pages=measured)
