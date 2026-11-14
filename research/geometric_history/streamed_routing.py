"""The existing Beneš algorithm with one-pass controls and linear live arrays."""

from .counted_history import require
from .deterministic_routing import switch_count
from .streamed_openings import Cursor


def configure(permutation):
    size = len(permutation)
    switch_count(size)
    require(all(type(i) is int for i in permutation)
            and sorted(permutation) == list(range(size)), 'not a permutation')

    def build(p):
        n = len(p)
        if n == 1:
            return
        if n == 2:
            yield p[0]
            return
        inverse, colors = [0] * n, [-1] * n
        for i, destination in enumerate(p):
            inverse[destination] = i
        for start in range(n):
            if colors[start] >= 0:
                continue
            colors[start] = 0
            pending = [start]
            while pending:
                i = pending.pop()
                for neighbor in (i ^ 1, inverse[p[i] ^ 1]):
                    if colors[neighbor] < 0:
                        colors[neighbor] = 1 - colors[i]
                        pending.append(neighbor)
                    require(colors[neighbor] != colors[i], 'nonalternating route cycle')
        for i in range(n // 2):
            yield colors[2 * i]
        upper = [p[2 * i + colors[2 * i]] // 2 for i in range(n // 2)]
        lower = [p[2 * i + 1 - colors[2 * i]] // 2 for i in range(n // 2)]
        yield from build(upper)
        yield from build(lower)
        for i in range(n // 2):
            yield colors[inverse[2 * i]]

    yield from build(tuple(permutation))


def route(items, controls, observer=None):
    expected, source = switch_count(len(items)), Cursor(controls)

    def swap(x, y):
        b = source.take('missing switch')
        require(type(b) is int and b in (0, 1), 'non-Boolean switch')
        u, v = (y, x) if b else (x, y)
        if observer is not None:
            observer(x, y, b, u, v)
        return u, v

    def walk(values):
        n = len(values)
        if n == 1:
            return values
        if n == 2:
            return swap(*values)
        upper, lower = [], []
        for i in range(0, n, 2):
            a, b = swap(values[i], values[i + 1])
            upper.append(a)
            lower.append(b)
        upper, lower = walk(upper), walk(lower)
        out = []
        for a, b in zip(upper, lower):
            out.extend(swap(a, b))
        return out

    out = tuple(walk(tuple(items)))
    source.finish('extra switch')
    require(source.count == expected, 'switch count')
    return out
