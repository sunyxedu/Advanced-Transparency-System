"""Explicit permutation ranges whose half-size witnesses must all differ."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Family:
    # Point x has coordinates (x, ranks[x]); boxes use inclusive x and y intervals.
    ranks: tuple[int, ...]
    boxes: tuple[tuple[int, int, int, int], ...]


def _family(size: int, clusters: int, half: int, deficit: int) -> Family:
    stride = deficit + 1
    span = half + (clusters - 1) * stride
    side = size // 2
    # Each half is a descending sequence. Every point of the second half is NE
    # of every point of the first; each interval of 'span' x-ranks is a cluster.
    ranks = tuple(range(side - 1, -1, -1)) + tuple(range(size - 1, side - 1, -1))
    boxes = []
    section = clusters * span
    for start in range(0, side - section + 1, section):
        for i in range(clusters):
            for j in range(clusters):
                left = start + i * span + j * stride
                right = side + start + j * span + i * stride
                boxes.append((left, right + half - 1, ranks[left + half - 1], ranks[right]))
    return Family(ranks, tuple(boxes))


def _check_threshold(half: int, deficit: int) -> None:
    if type(half) is not int or type(deficit) is not int or not 0 <= deficit < half:
        raise ValueError("integer half width s and deficit 0 ≤ d < s required")


def shifted_windows(clusters: int, half: int, deficit: int = 0) -> Family:
    """Give m² rectangles of size 2s with pairwise intersection smaller than s−d."""
    _check_threshold(half, deficit)
    if type(clusters) is not int or clusters < 1:
        raise ValueError("positive integer cluster count required")
    size = 2 * clusters * (half + (clusters - 1) * (deficit + 1))
    return _family(size, clusters, half, deficit)


def budgeted_witness(size: int, half: int, deficit: int = 0) -> Family:
    """Fit disjoint instances in the same two runs on a budget of exactly N ≥ 2s points."""
    _check_threshold(half, deficit)
    if type(size) is not int or size < 2 * half:
        raise ValueError("the point budget must accommodate a full two-cluster window")
    clusters = min(half // (deficit + 1), max(1, size // (4 * half)))
    return _family(size, clusters, half, deficit)
