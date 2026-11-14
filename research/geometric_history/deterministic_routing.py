"""Classic Beneš routing and explicit R1CS switch identities.

This is a deterministic permutation component, not a SNARK or a new network.
Whole records share each Boolean control; payload range/packing is external.
"""

from .counted_history import require


def switch_count(size):
    require(type(size) is int and size > 0 and size & (size - 1) == 0, 'network size')
    return size * (size.bit_length() - 1) - size // 2


def configure(permutation):
    """permutation[i] is the destination of input i; return all switch bits."""
    size = len(permutation)
    switch_count(size)
    require(all(type(i) is int for i in permutation)
            and sorted(permutation) == list(range(size)), 'not a permutation')
    controls = []

    def build(p):
        n = len(p)
        if n == 1:
            return
        if n == 2:
            controls.append(p[0])
            return
        inverse = [0] * n
        for i, destination in enumerate(p):
            inverse[destination] = i
        colors = [-1] * n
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
        controls.extend(colors[2 * i] for i in range(n // 2))
        upper = [p[2 * i + colors[2 * i]] // 2 for i in range(n // 2)]
        lower = [p[2 * i + 1 - colors[2 * i]] // 2 for i in range(n // 2)]
        build(upper)
        build(lower)
        controls.extend(colors[inverse[2 * i]] for i in range(n // 2))

    build(tuple(permutation))
    require(len(controls) == switch_count(size), 'configuration length')
    return tuple(controls)


def route(items, controls, observer=None):
    switch_count(len(items))
    require(type(controls) is tuple, 'control framing')
    cursor = 0

    def swap(x, y):
        nonlocal cursor
        require(cursor < len(controls), 'missing switch')
        b = controls[cursor]
        cursor += 1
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
    require(cursor == len(controls), 'extra switch')
    return out


def switch_residuals(x, y, b, u, v, prime):
    """Evaluate the stated 2*beta+1 rank-one constraints, modulo prime.

    This evaluates supplied wires; it does not prove field primality, payload
    bit ranges, commitment knowledge, or cryptographic soundness.
    """
    require(len(x) == len(y) == len(u) == len(v), 'switch component count')
    require(type(b) is int and 0 <= b < prime
            and all(type(z) is int and 0 <= z < prime for row in (x, y, u, v) for z in row),
            'noncanonical field wire')
    out = [b * (b - 1) % prime]
    out.extend(((a - c) * b - (d - c)) % prime for c, a, d in zip(x, y, u))
    out.extend((a + b - c - d) % prime for a, b, c, d in zip(u, v, x, y))
    return tuple(out)
