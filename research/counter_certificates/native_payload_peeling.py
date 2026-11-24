"""Recover missing body suffixes from the original salted posting groups or unsalted RFC frames."""

from collections import defaultdict
from dataclasses import dataclass
from functools import cache
from hashlib import sha256
from heapq import heapify, heappop, heappush

from ct_cold_disclosure import TreeHash
import nested_postings as native
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_source_batch import aligned_widths


@dataclass(frozen=True, slots=True)
class Anchor:
    raw: bool
    positions: tuple | range
    root: object

    def compile(self, unknown, values):
        """Fold all known material once. Only paths touching the current unknown content are reevaluated per candidate."""
        combine = TreeHash.join if self.raw else native.join
        work = 0
        def visit(a, n):
            nonlocal work
            if n == 1:
                p = self.positions[a]
                if p in unknown:
                    work += int(not self.raw)
                    return None, (lambda h: h) if self.raw else (lambda h: native.atom(p, h))
                h = values[p]
                require(h is not None, "more than one unknown identity in a native constraint")
                return (h if self.raw else native.atom(p, h)), None
            cut = split_size(n)
            left, f = visit(a, cut)
            right, g = visit(a + cut, n - cut)
            if f is None and g is None:
                return combine(left, right), None
            work += 2 if self.raw else 3
            if f is None:
                return None, lambda h: combine(left, g(h))
            if g is None:
                return None, lambda h: combine(f(h), right)
            return None, lambda h: combine(f(h), g(h))
        _, expr = visit(0, len(self.positions))
        require(expr is not None, "unused candidate constraint")
        return expr, work


def anchors(manifests, rows):
    """Rows provisionally specify the incidence geometry. Every true raw and group root must ultimately be checked."""
    result = []
    for m in manifests:
        found = defaultdict(list)
        for p in range(m.base, m.base + m.count):
            _, names = rows[p]
            require(type(names) is list and all(type(k) is bytes and len(k) == 32 for k in names)
                    and names == sorted(set(names)), "malformed candidate original labels")
            for name in names:
                found[int.from_bytes(name, "big")].append(p)
        require(set(found) == set(dict(m.rows)), "different original group roster")
        for key, ref in m.rows:
            ps = found[key]
            require((ps[0], ps[-1], len(ps)) == (ref.first, ref.last, ref.count), "incorrect native extrema or count")
            result.append(Anchor(False, tuple(ps), ref))
        pos = m.base
        for width, h in zip(aligned_widths(m.base, m.base + m.count), m.roots, strict=True):
            result.append(Anchor(True, range(pos, pos + width), h))
            pos += width
    return result


def plan(d, neighbors, costs=None):
    """Return (identity, usable anchor) in decoding order. None means transmit a complete literal instead."""
    edges = [set(v) for v in neighbors]
    adjacent = [[] for _ in range(d)]
    twos = [0] * d
    ready = []
    def schedule(e):
        v, = edges[e]
        priority = costs(e, v) if costs is not None else len(neighbors[e])
        heappush(ready, (priority, e, v))
    for e, remaining in enumerate(edges):
        for v in remaining:
            require(type(v) is int and 0 <= v < d, "unknown content identity")
            adjacent[v].append(e)
            twos[v] += len(remaining) == 2
        if len(remaining) == 1:
            schedule(e)
    def candidate(v):
        return -twos[v], -len(adjacent[v]), v
    seeds = [candidate(v) for v in range(d)]
    heapify(seeds)
    done = set()
    order = []
    while len(order) < d:
        while ready and ready[0][2] in done:
            heappop(ready)
        if ready:
            _, e, v = heappop(ready)
        else:
            while seeds and (seeds[0][2] in done or candidate(seeds[0][2]) != seeds[0]):
                heappop(seeds)
            _, _, v = heappop(seeds)
            e = None
        done.add(v)
        order.append((v, e))
        for item in adjacent[v]:
            left = edges[item]
            left.remove(v)
            if len(left) == 2:
                for w in left:
                    twos[w] += 1
                    heappush(seeds, candidate(w))
            elif len(left) == 1:
                w, = left
                twos[w] -= 1
                heappush(seeds, candidate(w))
                schedule(item)
    return order


def exact_count(d, edges):
    """Minimum literal seeds in the single-unknown grammar; the exponential search is only for small instances."""
    masks = [sum(1 << p for p in set(edge)) for edge in edges]
    @cache
    def optimum(s):
        while s:
            leaf = next((m & s for m in masks if (m & s).bit_count() == 1), 0)
            if not leaf:
                return 1 + min(optimum(s ^ (1 << p)) for p in range(d) if s >> p & 1)
            s ^= leaf
        return 0
    return optimum((1 << d) - 1)


def rank_bound(d, edges):
    """Every triangular submatrix has determinant one modulo two, so this upper-bounds any peeling matching."""
    basis = {}
    for edge in edges:
        row = sum(1 << i for i in set(edge))
        require(row.bit_length() <= d, "unknown incidence")
        while row:
            high = row.bit_length() - 1
            if high not in basis:
                basis[high] = row
                break
            row ^= basis[high]
    return len(basis)


def reduce_bound(d, edges, limit=14):
    """Strip forced recoveries, isolated variables and true twin seed requirements, then certify small components."""
    unknown = set(range(d))
    active = [set(edge) for edge in edges]
    free = twins = isolated = 0
    while True:
        active = [r & unknown for r in active]
        active = [set(g) for g in set(map(frozenset, active)) if g]
        singles = set().union(*(r for r in active if len(r) == 1))
        if singles:
            free += len(singles)
            unknown -= singles
            continue
        seen = defaultdict(list)
        neighbors = defaultdict(list)
        for j, row in enumerate(active):
            for i in row:
                neighbors[i].append(j)
        for i in sorted(unknown):
            seen[tuple(neighbors[i])].append(i)
        none = seen.pop((), [])
        isolated += len(none)
        out = set(none)
        for group in seen.values():
            out.update(group[1:])
            twins += len(group) - 1
        if not out:
            break
        unknown -= out
    upper = lower = free
    components = []
    while unknown:
        seed = unknown.pop()
        component, queue, visited = {seed}, [seed], set()
        while queue:
            for j in neighbors[queue.pop()]:
                if j in visited:
                    continue
                visited.add(j)
                fresh = active[j] - component
                component.update(fresh)
                unknown.difference_update(fresh)
                queue.extend(fresh)
        ids = {v:i for i,v in enumerate(sorted(component))}
        contracted = [{ids[i] for i in active[j]} for j in visited]
        n = len(ids)
        if n <= limit:
            a = b = n - exact_count(n, contracted)
        else:
            a = sum(m is not None for _,m in plan(n, contracted))
            b = rank_bound(n, contracted)
        lower += a
        upper += b
        components.append((n, a, b))
    return lower, upper, dict(free=free, forced_twin_seeds=twins, isolated_seeds=isolated, remaining=components)


def split_byte(body, back):
    offset = max(0, len(body) - 1 - back)
    return body[:offset] + body[offset + 1:], body[offset:offset + 1]


def recover(part, back, anchor, unknown, hashes):
    evaluate, blocks = anchor.compile(unknown, hashes)
    if part is None:
        h = TreeHash.leaf(b"")
        require(evaluate(h) == anchor.root, "unverified empty source original")
        return b"", h, 1, blocks
    require(type(part) is bytes, "incomplete body prefix")
    off = max(0, len(part) - back)
    prefix, suffix = part[:off], part[off:]
    start = sha256(b"\0" + prefix)
    for byte in range(256):
        trial = bytes([byte])
        h = start.copy()
        h.update(trial + suffix)
        value = h.digest()
        if evaluate(value) == anchor.root:
            return prefix + trial + suffix, value, byte + 1, (byte + 1) * blocks
    raise ValueError("no authentic completion for the returned original")
