"""Prepare constant-size membership openings for all live rows at all cuts of a closed trace."""

from bisect import bisect_left
from dataclasses import dataclass
from struct import pack

import external_prefix_caps as caps
from lifetime_quotients import all_witnesses, cover, product
from packed_digit_runs import require
from signed_run_support import challenge
from time_path_products import TimePathProducts
from vindex_history import digest, uint


TAG = b'LTMember1'


@dataclass(frozen=True, slots=True)
class Point:
    time: int
    scope: bytes
    root: bytes


def bridge_prime(profile, point, cohort, complement):
    transcript = caps.frame(b'LTBridge1', (profile.context, pack('>Q', point.time), point.scope,
                                           point.root, cohort, complement))
    prime = challenge(transcript, profile.challenge_bits)
    require(prime != 3, "no valid temporal challenge prime")
    return prime


def check_bridge(profile, point, cohort, complement, first, second, residue):
    require(isinstance(point, Point) and uint(point.time) and digest(point.scope), "invalid original anchor")
    group = profile.be
    target, a, b, u, v = map(group.unit, (point.root, cohort, complement, first, second))
    require(type(residue) is bytes and len(residue) == (profile.challenge_bits + 7) // 8,
            "noncanonical temporal quotient residue")
    r = int.from_bytes(residue, 'big')
    prime = bridge_prime(profile, point, cohort, complement)
    n = group.modulus
    require(r < prime and group.normalize(pow(u, prime, n) * pow(group.base, r, n)) == b
            and group.normalize(pow(v, prime, n) * pow(a, r, n)) == target,
            "invalid exponent bridge to the original live root")


def verify(profile, point, factor, opening):
    """The caller derives the token prime from the original row and authenticates the live root."""
    require(type(factor) is int and factor.bit_length() == profile.bits and factor % 2 == 1,
            "invalid temporal token representative")
    require(type(opening) is list and len(opening) == 7 and opening[0] == TAG,
            "invalid temporal membership format")
    _, cohort, complement, first, second, residue, member = opening
    check_bridge(profile, point, cohort, complement, first, second, residue)
    group = profile.be
    require(group.wire(pow(group.unit(member), factor, group.modulus)) == cohort, "row missing from the claimed cohort")


def containing_node(width, first, stop, cut):
    """Largest aligned subtree containing cut and lying wholly in [first, stop)."""
    require(type(width) is int and width > 0 and width & (width - 1) == 0 and
            all(type(x) is int for x in (first, stop, cut)) and 0 <= first <= cut < stop <= width,
            "row is not live at this cut")
    height = width.bit_length() - 1
    if first:
        height = min(height, (cut ^ (first - 1)).bit_length() - 1)
    if stop < width:
        height = min(height, (cut ^ stop).bit_length() - 1)
    return (width + cut) >> height, height


class Archive:
    def __init__(self, profile, points, lives, *, allow_disjoint_repetitions=False):
        self.profile = profile
        self.points = tuple(points)
        require(self.points and all(isinstance(p, Point) and uint(p.time) and digest(p.scope) for p in self.points),
                "missing or invalid temporal cuts")
        times = [p.time for p in self.points]
        require(all(a < b for a, b in zip(times, times[1:])), "original cutoffs out of order")
        tree = TimePathProducts(profile.be, len(times))
        self.width = tree.width
        layers = self.width.bit_length()
        indexed = [dict() for _ in range(2 * self.width)]
        self.ranges, self.members = [], []
        seen = {}
        for ordinal, life in enumerate(lives):
            require(uint(life.born) and (life.spent is None or uint(life.spent) and life.spent >= life.born)
                    and type(life.factor) is int and life.factor.bit_length() == profile.bits
                    and life.factor % 2 == 1 and (allow_disjoint_repetitions or life.factor not in seen),
                    "invalid or repeated temporal row")
            first = bisect_left(times, life.born)
            stop = len(times) if life.spent is None else bisect_left(times, life.spent)
            seen.setdefault(life.factor, []).append((first, stop))
            self.ranges.append((first, stop))
            self.members.append([None] * (2 * layers))
            for node in cover(self.width, first, stop):
                indexed[node][ordinal] = life.factor

        if allow_disjoint_repetitions:
            for uses in seen.values():
                occupied = sorted((a, b) for a, b in uses if a < b)
                require(all(end <= start for (_, end), (start, _) in zip(occupied, occupied[1:])),
                        "simultaneous duplicate temporal representative")

        factors = [product(members.values()) for members in indexed]
        roots = tree.roots(factors)
        require(all(profile.be.wire(root) == point.root for root, point in zip(roots, self.points, strict=True)),
                "a temporal live set differs from its authenticated root")
        cohort_roots = [profile.be.wire(tree.power(profile.be.base, d)) for d in factors]
        self.attachments = sum(map(len, indexed))
        for node, members in enumerate(indexed):
            if members:
                height = layers - node.bit_length()
                slot = 2 * height + node % 2
                for ordinal, witness in all_witnesses(profile.be, members).items():
                    self.members[ordinal][slot] = witness

        self.bridges = []
        for depth in range(layers):
            self.bridges.append(self._prepare_depth(tree, factors, cohort_roots, depth))
        self.path_exponent_bits = tree.exponent_bits

    def _prepare_depth(self, tree, factors, cohort_roots, depth):
        profile, group = self.profile, self.profile.be
        size = len(self.points)
        first = 1 << depth
        end = 2 * first
        branch_width = self.width // first
        at = [first + i // branch_width for i in range(size)]
        out = [None] * size
        if not any(factors[v] > 1 for v in at):
            return out
        cohort = [1] * len(factors)
        cohort[first:end] = factors[first:end]
        complement = factors.copy()
        complement[first:end] = [1] * first
        bases = [group.wire(b) for b in tree.roots(complement)]
        challenges = [bridge_prime(profile, point, cohort_roots[v], bases[t]) if factors[v] > 1 else 1
                      for t, (point, v) in enumerate(zip(self.points, at, strict=True))]
        moduli = tree.challenge_tree(challenges)
        whole = tree.quotients(factors, moduli)
        quotients = tree.quotients(complement, moduli)
        local = tree.quotients(cohort, moduli)
        for t, prime in enumerate(challenges):
            if prime == 1:
                continue
            total, residue = whole[t]
            u, r = quotients[t]
            j, d = local[t]
            carry, expected = divmod(d * r, prime)
            require(expected == residue, "incompatible temporal product remainders")
            denominator = tree.power(j, r) * tree.power(group.base, carry) % group.modulus
            v = total * pow(denominator, -1, group.modulus)
            out[t] = (cohort_roots[at[t]], bases[t], group.wire(u), group.wire(v),
                      r.to_bytes((profile.challenge_bits + 7) // 8, 'big'))
        return out

    def opening(self, cut, ordinal):
        require(type(cut) is int and 0 <= cut < len(self.points) and type(ordinal) is int
                and 0 <= ordinal < len(self.ranges), "unknown cut or token ordinal")
        first, stop = self.ranges[ordinal]
        node, height = containing_node(self.width, first, stop, cut)
        witness = self.members[ordinal][2 * height + node % 2]
        bridge = self.bridges[node.bit_length() - 1][cut]
        require(witness is not None and bridge is not None, "missing prepared temporal witness")
        return [TAG, *bridge, witness]
