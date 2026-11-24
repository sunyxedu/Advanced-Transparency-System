"""Disjoint native computation subtrees on cold historical singleton queries."""

from dataclasses import dataclass

from native_archive_orbit import reverse_bits


@dataclass(frozen=True)
class Bound:
    depth: int
    stride: int
    queries: int
    roots: int
    words: int


def cone_bound(height, updates, total_calls, depth, *, disjoint_paths=False):
    """Return a finite lower in digest words for a perfect bit-reversal history.

    total_calls counts all fresh oracle operations by one cold query. Add the
    mandatory client path if the service can use that path in decoding, or use
    disjoint_paths to exclude its gate outputs from every protected subtree.
    The sample starts after a full warm-up and issues every point update.
    """
    if not (1 <= depth < height and updates >= 1 and total_calls >= 0):
        raise ValueError('invalid historical geometry or oracle budget')
    width = (1 << depth) - 1
    # Opposite children are offset by half their local update period.
    separation = 1 << (depth - 1)
    if disjoint_paths:
        separation *= 2
    stride = separation | 1
    queries = (updates - 1) // stride + 1
    roots = queries * ((height - 1) // depth)
    return Bound(depth, stride, queries, roots, max(0, roots - queries * total_calls // width))


def best_bound(height, updates, total_calls, *, disjoint_paths=False):
    """Choose a depth using its exact integer lower bound."""
    return max((cone_bound(height, updates, total_calls, d, disjoint_paths=disjoint_paths)
                for d in range(1, height)),
               key=lambda bound: (bound.words, -bound.depth))


def pruned_bound(costs, total_calls):
    """Lower after granting literal warm nodes in disjoint challenge subtrees.

    Each cost counts only the surviving native gates above a free stopping
    node. With no first-use disclosure in that subtree every such gate consumes
    an oracle call somewhere in the joint transcript.
    """
    costs = sorted(costs)
    if total_calls < 0 or any(c < 0 for c in costs):
        raise ValueError('negative native work')
    for offset, cost in enumerate(costs):
        if cost > total_calls:
            return len(costs) - offset
        total_calls -= cost
    return 0


def requests(height, updates, depth, *, disjoint_paths=False):
    """Yield (issue time, slot, native side roots) for the disjoint-subtree packing."""
    plan = cone_bound(height, updates, 0, depth, disjoint_paths=disjoint_paths)
    size = 1 << height
    for time in range(size, size + updates, plan.stride):
        slot = reverse_bits(time % size, height)
        sides = tuple((j, (slot >> j) ^ 1) for j in range(depth, height, depth))
        yield time, slot, sides


def cone(height, time, root, depth):
    """Yield every protected (native height, coordinate, last mutation) at this date."""
    level, index = root
    if not (1 <= depth <= level < height and 0 <= index < 1 << (height - level)):
        raise ValueError('invalid proper native subtree')
    for distance in range(depth):
        j = level - distance
        period = 1 << (height - j)
        for position in range(index << distance, (index + 1) << distance):
            residue = reverse_bits(position, height - j)
            birth = time - (time - residue) % period
            yield j, position, birth
