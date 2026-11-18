"""Authenticate the size of a canonical RFC posting tree whose map value contains only a hash."""

from dataclasses import dataclass

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_history import digest, fold, leaf, uint


def spine(count):
    require(uint(count) and count > 0, 'nonempty posting count')
    bits = count-1
    return tuple(h for h in reversed(range(bits.bit_length())) if bits & (1 << h))


def measured(heights):
    """Check both end heights of every consecutive run on the right spine."""
    values = set(heights)
    return {h for h in heights if h+1 not in values or h-1 not in values}


@dataclass(frozen=True)
class HeightOpening:
    position: int
    left_siblings: tuple


@dataclass(frozen=True)
class CountOpening:
    mountains: tuple
    last: int


def verify_count(value_root, start, end, count, proof):
    """The authenticated key maps to the root of a canonical, strictly increasing posting tree."""
    require(digest(value_root) and uint(start) and uint(end) and uint(count) and 0 < count <= end-start
            and type(proof) is CountOpening and uint(proof.last) and start <= proof.last < end and
            type(proof.mountains) is tuple, 'invalid posting count claim')
    heights = spine(count)
    require(len(proof.mountains) == len(heights), 'incorrect right spine')
    selected = measured(heights)
    roots = []
    previous = start-1
    for height, item in zip(heights, proof.mountains):
        if height in selected:
            require(type(item) is HeightOpening and uint(item.position) and previous < item.position < proof.last
                    and type(item.left_siblings) is tuple and len(item.left_siblings) == height,
                    'incorrect height opening')
            node = leaf(item.position)
            for sibling in item.left_siblings:
                require(digest(sibling), 'invalid mountain sibling')
                node = TreeHash.join(sibling, node)
            previous = item.position
        else:
            require(digest(item), 'expected opaque mountain')
            node = item
        roots.append(node)
    require(fold([*roots, leaf(proof.last)]) == value_root, 'count opening root mismatch')
    return count


def prove_count(gateway):
    head = gateway.page(gateway.end)
    require(head is not None, 'missing present-key page')
    count = head.end
    heights = spine(count)
    selected = measured(heights)
    # The prefix just before the last leaf is precisely the right spine's
    # list of perfect siblings. Only selected heights require additional reads.
    peaks, _ = head.frontier(count-1)
    require(fold([*peaks, leaf(head.positions[-1])]) == gateway.root, 'incorrect head page')
    mountains, end = [], 0
    for height, root in zip(heights, peaks):
        end += 1 << height
        if height in selected:
            rank = end-1
            page = gateway.page_containing(rank, (head,))
            prefix, _ = page.frontier(rank)
            siblings = tuple(reversed(prefix[-height:])) if height else ()
            item = HeightOpening(page.positions[rank-page.preceding], siblings)
        else:
            item = root
        mountains.append(item)
    proof = CountOpening(tuple(mountains), head.positions[-1])
    verify_count(gateway.root, gateway.start, gateway.end, count, proof)
    return count, proof
