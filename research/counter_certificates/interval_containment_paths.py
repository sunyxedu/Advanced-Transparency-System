"""Route an arbitrary half-open lifetime to a point with at most four containment edges."""

from packed_digit_runs import require


def split(first, last):
    """First index of the right half at the lowest binary split separating two indices."""
    bit = (first ^ last).bit_length() - 1
    return ((first >> (bit + 1)) << (bit + 1)) + (1 << bit)


def route(width, left, right, time):
    require(type(width) is int and width > 0 and width.bit_count() == 1
            and all(type(x) is int for x in (left, right, time)) and 0 <= left <= time < right <= width,
            "point outside the original lifetime")
    lifetime, point = (left, right), (time, time + 1)
    if lifetime == point:
        return (point,)
    origin = 0
    height = width.bit_length() - 1
    while True:
        child_height = 0 if height <= 6 else 2 * (height - 1).bit_length()
        child_width = 1 << child_height
        first = (max(origin, left) - origin + child_width - 1) // child_width
        last = (min(origin + (1 << height), right) - origin) // child_width - 1
        child = (time - origin) // child_width
        if first <= child <= last:
            break
        origin += child * child_width
        height = child_height

    def span(a, b):
        return origin + a * child_width, origin + b * child_width

    nodes = [lifetime]
    if first < last:
        mid = split(first, last)
        if child < mid:
            nodes.append(span(first, mid))
            if first < child:
                nodes.append(span(split(first, child), mid))
        else:
            nodes.append(span(mid, last + 1))
            if child < last:
                nodes.append(span(mid, split(child, last)))
    nodes.extend((span(child, child + 1), point))
    return tuple(v for i, v in enumerate(nodes) if not i or v != nodes[i-1])
