"""Detachable public endpoints for products of page-coordinate primes, and balanced integer CRT."""

from struct import pack

import external_prefix_caps as caps
from lifetime_quotients import all_witnesses, product
from packed_digit_runs import require
from signed_run_support import SignedVector, challenge


def combine(congruences):
    """Return the least nonnegative solution and the product of pairwise coprime moduli."""
    layer = list(congruences)
    require(all(type(m) is int and type(a) is int and m > 1 and 0 <= a < m for a, m in layer),
            "invalid canonical CRT congruences")
    if not layer:
        return 0, 1
    while len(layer) > 1:
        following = []
        for i in range(0, len(layer) - 1, 2):
            a, m = layer[i]
            b, n = layer[i+1]
            offset = (b - a) * pow(m, -1, n) % n
            following.append((a + m * offset, m * n))
        if len(layer) % 2:
            following.append(layer[-1])
        layer = following
    return layer[0]


def batch_quotients(group, exponent, moduli):
    """Return (g^floor(A/m), A mod m) at all leaves on a shared product tree."""
    moduli = list(moduli)
    require(type(exponent) is int and exponent >= 0 and all(type(m) is int and m > 1 for m in moduli),
            "invalid CRT quotient query")
    if not moduli:
        return []
    width = 1 << (len(moduli) - 1).bit_length()
    tree = [1] * (2 * width)
    tree[width:width + len(moduli)] = moduli
    for n in range(width - 1, 0, -1):
        tree[n] = tree[2*n] * tree[2*n+1]
    q, r = divmod(exponent, tree[1])
    pending = [(1, pow(group.base, q, group.modulus), r)]
    answers = [None] * len(moduli)
    while pending:
        n, z, r = pending.pop()
        if n >= width:
            answers[n-width] = group.wire(z), r
        else:
            for c in (2*n, 2*n+1):
                if tree[c] > 1:
                    carry, residue = divmod(r, tree[c])
                    u = pow(z, tree[n] // tree[c], group.modulus) * pow(group.base, carry, group.modulus)
                    pending.append((c, u % group.modulus, residue))
    return answers


def _prime(domain, bits):
    p = challenge(domain, bits)
    require(p != 3, "deterministic prime schedule exhausted")
    return p


class PublicSchedule:
    def __init__(self, group, radix, challenge_bits=128):
        require(isinstance(group, SignedVector) and type(radix) is int and 2 <= radix < 1 << 32
                and radix.bit_count() == 1 and type(challenge_bits) is int and 64 <= challenge_bits < 257
                and group.modulus.bit_length() // 2 - 4 >= 257, "incorrect public CRT setup")
        self.group, self.radix, self.challenge_bits = group, radix, challenge_bits
        self.context = caps.hashed(b'CRT-grid1', group.identity, pack('>IH', radix, challenge_bits))

    def coordinate(self, digit, time):
        require(type(digit) is int and 0 <= digit < self.radix and type(time) is int and 0 <= time < self.radix,
                "invalid CRT coordinate")
        return _prime(caps.frame(b'CRT-coordinate1', (self.context, pack('>II', digit, time))), 257)

    def entry_factor(self, key, value):
        return _prime(caps.frame(b'CRT-public-entry1', (self.context, key, value)), 257)

    def address(self, digit, end):
        if digit is None:
            require(type(end) is int and 0 <= end < self.radix, "invalid column endpoint")
            return pack('>BI', 0, end)
        require(type(digit) is int and 0 <= digit < self.radix and type(end) is int and 0 <= end <= self.radix,
                "invalid slot-prefix endpoint")
        return pack('>BII', 1, digit, end)


class Reader:
    """Only the small authenticated public-table root is needed outside the shared group parameters."""

    def __init__(self, schedule, root):
        schedule.group.unit(root)
        self.schedule, self.root = schedule, root
        self.identity = caps.hashed(b'CRT-regpin1', schedule.context, root)

    def endpoint(self, digit, end, evidence):
        s, group = self.schedule, self.schedule.group
        key = s.address(digit, end)
        if digit is not None and end == 0:
            require(evidence is None, "unexpected public base evidence")
            return group.base
        require(type(evidence) is list and len(evidence) == 2, "missing parameter opening")
        value, member = evidence
        actual, w = group.unit(value), group.unit(member)
        require(group.wire(pow(w, s.entry_factor(key, value), group.modulus)) == self.root,
                "incorrect public endpoint or scope")
        return actual


class Registry:
    def __init__(self, schedule):
        s, group, b = schedule, schedule.group, schedule.radix
        self.schedule = s
        self.primes = [[s.coordinate(i, t) for t in range(b)] for i in range(b)]
        require(len({p for row in self.primes for p in row}) == b * b, "coordinate prime collision")
        self.values = {}
        self.columns = [product(self.primes[i][t] for i in range(b)) for t in range(b)]
        for t in range(b):
            endpoint = group.base
            for i in range(b):
                prime = self.primes[i][t]
                endpoint = pow(endpoint, prime, group.modulus)
            self.values[s.address(None, t)] = group.wire(endpoint)
        for i, row in enumerate(self.primes):
            endpoint = group.base
            for j, prime in enumerate(row, 1):
                endpoint = pow(endpoint, prime, group.modulus)
                self.values[s.address(i, j)] = group.wire(endpoint)
        factors = {key: s.entry_factor(key, value) for key, value in self.values.items()}
        require(len(set(factors.values())) == len(factors), "public entry representative collision")
        root = group.base
        for factor in factors.values():
            root = pow(root, factor, group.modulus)
        self.reader = Reader(s, group.wire(root))
        self.witnesses = all_witnesses(group, factors)

    def evidence(self, digit, end):
        key = self.schedule.address(digit, end)
        return None if digit is not None and end == 0 else [self.values[key], self.witnesses[key]]

    def endpoint(self, digit, end):
        key = self.schedule.address(digit, end)
        group = self.schedule.group
        return group.base if digit is not None and end == 0 else group.unit(self.values[key])


def quotient_target(group, numerator, denominator):
    return group.wire(group.unit(numerator) * pow(group.unit(denominator), -1, group.modulus))


def coins(schedule, context, base, target, h0, h1):
    group = schedule.group
    tag = caps.frame(b'CRT-step-proof1', (schedule.context, context, base, target, group.wire(h0), group.wire(h1)))
    return _prime(tag, schedule.challenge_bits)


def prove_power(schedule, context, base, target, h0, h1, exponent):
    group = schedule.group
    prime = coins(schedule, context, base, target, h0, h1)
    q, r = divmod(exponent, prime)
    return [group.wire(pow(h0, q, group.modulus)), group.wire(pow(group.unit(base), q, group.modulus)),
            r.to_bytes((schedule.challenge_bits + 7)//8, 'big')]


def check_power(schedule, context, base, target, h0, h1, proof):
    group = schedule.group
    require(type(proof) is list and len(proof) == 3 and type(proof[2]) is bytes
            and len(proof[2]) == (schedule.challenge_bits + 7)//8, "invalid public-product power proof")
    w, t, u, v = map(group.unit, (base, target, proof[0], proof[1]))
    prime = coins(schedule, context, base, target, h0, h1)
    r = int.from_bytes(proof[2], 'big')
    n = group.modulus
    require(r < prime and group.normalize(pow(u, prime, n) * pow(h0, r, n)) == h1
            and group.normalize(pow(v, prime, n) * pow(w, r, n)) == t, "incorrect public-product relation")
