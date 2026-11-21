"""A constant-hop temporal membership proof with an iterated-logarithm storage factor."""

from bisect import bisect_left

import external_prefix_caps as caps
from interval_containment_paths import route
from lifetime_quotients import product
from packed_digit_runs import require
from temporal_membership import Point, bridge_prime, check_bridge
from vindex_history import digest, uint


TAG = b'LTContain1'


def edge_scope(scope):
    return caps.hashed(b'LT-edge-domain1', scope)


def verify(profile, point, factor, opening):
    require(isinstance(point, Point) and uint(point.time) and digest(point.scope) and type(factor) is int
            and factor.bit_length() == profile.bits and factor % 2 == 1, "malformed interval membership statement")
    require(type(opening) is list and len(opening) == 4 and opening[0] == TAG and type(opening[3]) is list
            and len(opening[3]) <= 4, "incorrect containment path")
    group = profile.be
    _, root, member, chain = opening
    group.unit(root)
    require(group.wire(pow(group.unit(member), factor, group.modulus)) == root, "invalid initial membership")
    scope = edge_scope(point.scope)
    for step in chain:
        require(type(step) is list and len(step) == 5, "incorrect interval edge")
        child, complement, first, second, residue = step
        check_bridge(profile, Point(0, scope, child), root, complement, first, second, residue)
        root = child
    require(root == point.root, "interval proof misses the original live root")


class Archive:
    def __init__(self, profile, points, lives, *, allow_disjoint_repetitions=False):
        self.points = tuple(points)
        require(self.points and all(isinstance(point, Point) and uint(point.time) and digest(point.scope)
                and point.scope == self.points[0].scope for point in self.points), "inconsistent interval root scopes")
        times = [point.time for point in self.points]
        require(all(a < b for a, b in zip(times, times[1:])), "unordered interval roots")
        count = len(times)
        self.width = 1 << (count-1).bit_length()
        self.ranges = []
        primes = []
        uses = {}
        nodes = {(t, t+1) for t in range(count)}
        edges = set()
        for tok in lives:
            require(uint(tok.born) and (tok.spent is None or uint(tok.spent) and tok.born <= tok.spent)
                    and type(tok.factor) is int and tok.factor.bit_length() == profile.bits and tok.factor % 2 == 1
                    and (allow_disjoint_repetitions or tok.factor not in uses), "invalid interval token")
            lo = bisect_left(times, tok.born)
            hi = count if tok.spent is None else bisect_left(times, tok.spent)
            self.ranges.append((lo, hi))
            primes.append(tok.factor)
            uses.setdefault(tok.factor, []).append((lo, hi))
            for t in range(lo, hi):
                path = route(self.width, lo, hi, t)
                nodes.update(path)
                edges.update(zip(path, path[1:]))
        if allow_disjoint_repetitions:
            for intervals in uses.values():
                occupied = sorted((a, b) for a, b in intervals if a < b)
                require(all(end <= start for (_, end), (start, _) in zip(occupied, occupied[1:])),
                        "simultaneous duplicate interval representative")
        exponents = {i: product(p for (a, b), p in zip(self.ranges, primes, strict=True) if a <= i[0] and i[1] <= b)
                     for i in nodes}
        group = profile.be
        roots = {i: group.wire(pow(group.base, exponent, group.modulus)) for i, exponent in exponents.items()}
        require(all(roots[t, t+1] == point.root for t, point in enumerate(self.points)),
                "interval product differs from a supplied time root")
        self.starts = [(roots[i], group.wire(pow(group.base, exponents[i] // p, group.modulus))) if i[0] < i[1] else None
                       for i, p in zip(self.ranges, primes, strict=True)]
        self.edge_keys = sorted(edges)
        self.receipts = []
        scope = edge_scope(self.points[0].scope)
        for parent, child in self.edge_keys:
            quotient, remainder = divmod(exponents[child], exponents[parent])
            require(remainder == 0, "inconsistent interval containment products")
            z = group.wire(pow(group.base, quotient, group.modulus))
            prime = bridge_prime(profile, Point(0, scope, roots[child]), roots[parent], z)
            q, r = divmod(quotient, prime)
            first = group.wire(pow(group.base, q, group.modulus))
            second = group.wire(pow(group.unit(roots[parent]), q, group.modulus))
            self.receipts.append((roots[child], z, first, second, r.to_bytes((profile.challenge_bits+7)//8, 'big')))

    def opening(self, cut, ordinal):
        require(type(cut) is int and 0 <= cut < len(self.points) and type(ordinal) is int
                and 0 <= ordinal < len(self.ranges), "unknown interval membership")
        start, end = self.ranges[ordinal]
        path = route(self.width, start, end, cut)
        root, member = self.starts[ordinal]
        chain = []
        for edge in zip(path, path[1:]):
            at = bisect_left(self.edge_keys, edge)
            require(at < len(self.edge_keys) and self.edge_keys[at] == edge, "interval bridge not prepared")
            chain.append(list(self.receipts[at]))
        return [TAG, root, member, chain]
