"""Independent small combinatorial and finite-field checks for laminar noisy window broadcast."""

from functools import lru_cache
from itertools import combinations, product
from random import Random

from laminar_window_repair import Codec, Demand, Plan


def mask(lo, hi):
    return ((1 << (hi - lo)) - 1) << lo


def brute_support(plan):
    """Enumerate every possible witness, with no child dynamic program."""
    supports = {v: mask(*v) for v in plan.order}
    installed = {}
    for v in sorted(plan.order, key=lambda z: z[1] - z[0]):
        desc = [u for u in installed if v[0] <= u[0] and u[1] <= v[1]]
        best = 0
        w = supports[v]
        while w:
            if w.bit_count() <= plan.radii[v]:
                best = max(best, w.bit_count() - sum(installed[u] for u in desc if w & supports[u]))
            w = (w - 1) & supports[v]
        installed[v] = best
    return installed


def brute_subcube(plan):
    # A coordinate subcube is a clique exactly when none of its nonempty
    # difference supports is invisible to every demanding receiver.
    regions = [(mask(*v), r) for v, r in plan.radii.items()]
    safe = [True] * (1 << plan.size)
    for s in range(1, len(safe)):
        if not any(0 < (s & span).bit_count() <= r for span, r in regions):
            safe[s] = False
        bit = s
        while safe[s] and bit:
            b = bit & -bit
            safe[s] = safe[s ^ b]
            bit -= b
    return safe


def check_plans():
    rng = Random(78164)
    seen = 0
    for n in range(9):
        for trial in range(70):
            queue = [(0, n)] if n else []
            ds = []
            while queue:
                a, b = queue.pop()
                if rng.randrange(4):
                    ds.append(Demand(a, b, rng.randrange(b - a + 1), rng.randrange(3)))
                if b - a > 1:
                    split = rng.randrange(a + 1, b)
                    queue.extend([(a, split), (split, b)])
            ds.extend([Demand(0, 0), Demand(n, n, 4, 3)])
            if ds and trial % 2:
                d = rng.choice(ds)
                ds.append(Demand(d.lo, d.hi, rng.randrange(3), rng.randrange(3)))
            layout = Plan(n, ds)
            assert layout.installed == brute_support(layout)
            safe = brute_subcube(layout)
            witness = layout.clique()
            assert len(witness) == len(set(witness)) == layout.total
            assert safe[sum(1 << i for i in witness)]
            assert layout.total == max(i.bit_count() for i, valid in enumerate(safe) if valid)
            if trial % 5 == 0:
                equal = Plan(n, [Demand(d.lo, d.hi, 0, 1) for d in ds])
                for v, t in equal.installed.items():
                    unused = v[1] - v[0] - sum(b - a for a, b in equal.children[v])
                    assert t == min(unused, 2)
            seen += 1
    deep = Plan(1200, [Demand(0, i, 1) for i in range(1, 1201)])
    assert deep.total == 1200 and deep.clique() == tuple(range(1200))
    huge = Plan(10**12, [Demand(0, 10**12, 2), Demand(3, 9, 0, 1)])
    assert huge.total == 4 and len(huge.clique()) == 4
    try:
        Plan(5, [Demand(0, 3), Demand(2, 5)])
    except ValueError:
        pass
    else:
        raise AssertionError('accepted crossing windows')
    return seen


def best_partition_mds(plan):
    """Compare with the optimum over all disjoint-coordinate partition-MDS codes.

    Positions in one atom have exactly the same receiver membership. Enumerating every
    sub-multiset of atom counts therefore considers all blocks of every partition.
    """
    cuts = sorted({x for span in plan.radii for x in span})
    segments = [(a, b) for a, b in zip(cuts, cuts[1:])
                if any(a >= lo and b <= hi and d for (lo, hi), d in plan.radii.items())]
    receivers = [(tuple(lo <= a and b <= hi for a, b in segments), d)
                 for (lo, hi), d in plan.radii.items() if d]

    @lru_cache(None)
    def one(block):
        seen = [(sum(n for n, present in zip(block, member) if present), d)
                for member, d in receivers]
        saving = min(max(0, count - d) for count, d in seen if count)
        return sum(block) - saving

    @lru_cache(None)
    def best(remaining):
        if not any(remaining):
            return 0
        pivot = next(i for i, n in enumerate(remaining) if n)
        return min(one(part) + best(tuple(n - j for n, j in zip(remaining, part)))
                   for part in product(*(range(n + 1) for n in remaining)) if part[pivot])

    return best(tuple(b - a for a, b in segments))


def example():
    return [Demand(0, 16, 0, 2), Demand(0, 14, 0, 2), Demand(14, 16, 0, 1),
            Demand(0, 10, 0, 1), Demand(10, 14, 0, 1)]


@lru_cache(None)
def observations(field, demand, original):
    """Enumerate allowed cache contents without a distance-between-messages formula."""
    variants = product((None, *range(field)), repeat=len(original))
    return frozenset(z for z in variants if z.count(None) <= demand.erasures and
                     sum(y is not None and y != x for x, y in zip(original, z)) <= demand.errors)


def conflict_graph(field, size, demands):
    words = tuple(product(range(field), repeat=size))
    neighbors = [0] * len(words)
    for j, a in enumerate(words):
        for k in range(j):
            b = words[k]
            for d in demands:
                x, y = a[d.lo:d.hi], b[d.lo:d.hi]
                if x != y and observations(field, d, x) & observations(field, d, y):
                    neighbors[j] |= 1 << k
                    neighbors[k] |= 1 << j
                    break
    return neighbors


def largest_clique(neighbors):
    """Exact branch-and-bound with a greedy coloring upper bound."""
    best = 0

    def search(possible, taken):
        nonlocal best
        best = max(best, taken)
        order = []
        colors = []
        remaining = possible
        color = 0
        while remaining:
            color += 1
            allowed = remaining
            while allowed:
                bit = allowed & -allowed
                index = bit.bit_length() - 1
                order.append(index)
                colors.append(color)
                remaining ^= bit
                allowed &= ~bit & ~neighbors[index]
        for i in range(len(order) - 1, -1, -1):
            if taken + colors[i] <= best:
                return
            index = order[i]
            search(possible & neighbors[index], taken + 1)
            possible &= ~(1 << index)

    search((1 << len(neighbors)) - 1, 0)
    return best


def reject(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError(f'accepted invalid input to {function.__name__}')


def check_conflicts():
    cases = [
        (2, 3, [Demand(0, 3, 1), Demand(0, 1, 1), Demand(1, 2, 1)]),
        (2, 3, [Demand(0, 3, 0, 1), Demand(0, 2, 1), Demand(2, 3, 1)]),
        (3, 3, [Demand(0, 3, 0, 1), Demand(0, 3, 2), Demand(0, 2, 1), Demand(3, 3, 3)]),
        (3, 3, [Demand(0, 3, 1, 1), Demand(1, 3, 0, 1)]),
        (3, 3, [Demand(0, 1, 0), Demand(1, 2, 0), Demand(2, 3, 0)]),
    ]
    recoveries = 0
    for field, size, ds in cases:
        p = Plan(size, ds)
        graph = conflict_graph(field, size, ds)
        assert largest_clique(graph) == field**p.total
        c = Codec.generate(p, field, seed=9461, max_attempts=2048)
        for source in product(range(field), repeat=size):
            broadcast = c.encode(source)
            for d in ds:
                exact = tuple(source[d.lo:d.hi])
                packet = c.local_packet(d, broadcast)
                for cache in observations(field, d, exact):
                    assert c.decode_local(d, cache, packet) == exact
                    recoveries += 1

    # Four binary positions cannot have four pairwise independent nonzero
    # columns in a two-dimensional field space. Even nonlinear length two is
    # ruled out by the literal confusion graph's five-message clique.
    binary = Plan(4, [Demand(0, 4, 0, 1)])
    assert binary.total == 2
    assert largest_clique(conflict_graph(2, 4, binary.demands)) == 5
    reject(Codec.generate, binary, 2, 0, 4)
    return recoveries


def verify_noise(code, ds, source, rng):
    """Every allowed support is tested with nonzero, undisclosed error magnitudes."""
    field = code.prime
    payload = code.encode(source)
    checks = 0
    for d in ds:
        truth = tuple(source[d.lo:d.hi])
        local = code.local_packet(d, payload)
        for nh in range(min(d.erasures, len(truth)) + 1):
            for holes in combinations(range(len(truth)), nh):
                known = tuple(j for j in range(len(truth)) if j not in holes)
                for ne in range(min(d.errors, len(known)) + 1):
                    for faults in combinations(known, ne):
                        cache = list(truth)
                        for j in holes:
                            cache[j] = None
                        for j in faults:
                            cache[j] = (cache[j] + rng.randrange(1, field)) % field
                        # This call is given neither the original word, the fault locations,
                        # another window's cache, nor the ancestor's extra parity symbols.
                        assert code.decode_local(d, cache, local) == truth
                        checks += 1
        reject(code.decode_local, d, truth, local + b'\x00')
        if local:
            bad = bytearray(local)
            bad[:code.word_bytes] = field.to_bytes(code.word_bytes, 'big')
            reject(code.decode_local, d, truth, bad)
    return checks


def check_packet():
    ds = example()
    p = Plan(16, ds)
    assert (p.total, best_partition_mds(p), sum(d.radius for d in ds)) == (8, 10, 14)
    assert p.field_bounds() == (750, 11388)
    rng = Random(470846)
    stats = {}
    for field in (251, 65537, 0xffffffff00000001):
        c = Codec.generate(p, field, seed=76548)
        source = [rng.randrange(field) for _ in range(16)]
        source[0] = 0
        source[-1] = field - 1
        checks = verify_noise(c, ds, source, rng)
        clone = Codec(p, field, (r.coeff for r in c.rows))
        assert clone.encode(source) == c.encode(source)
        assert all(clone.decode(d, source[d.lo:d.hi], c.encode(source)) == tuple(source[d.lo:d.hi])
                   for d in ds)
        reject(c.encode, source + [0])
        reject(c.encode, source[:-1] + [field])
        reject(Codec, p, field, [(0,) * len(r.coeff) for r in c.rows])
        stats[field] = dict(trials=c.trials, bytes=len(c.encode(source)), tested=checks)
    mixed = [Demand(0, 7, 1, 1), Demand(0, 7, 0, 2), Demand(0, 3, 0, 1),
             Demand(3, 7, 2, 0), Demand(1, 2, 1, 0)]
    m = Plan(7, mixed)
    assert m.radii[0, 7] == 4
    c = Codec.generate(m, 251, seed=8376)
    source = [250, 0, 1, 192, 12, 101, 81]
    mixed_count = verify_noise(c, mixed, source, rng)
    reject(c.decode, mixed[0], [None] * 7, c.encode(source))
    reject(c.decode, mixed[0], source, b'')
    reject(c.decode, Demand(0, 1, 1, 0), [0], c.encode(source))
    for modulus in (1, 4, 9, 341550071728321, 1 << 64):
        reject(Codec.generate, m, modulus)
    # Empty forests and zero-length receivers have empty local and global wire.
    empty = Demand(0, 0, 4, 3)
    blank = Codec.generate(Plan(0, [empty]), 251)
    assert blank.decode(empty, (), blank.encode(())) == ()
    return stats, mixed_count


if __name__ == '__main__':
    import json

    data = dict(plans=check_plans(), exhaustive_cache_decodes=check_conflicts())
    data['fields'], data['mixed_location_decodes'] = check_packet()
    print(json.dumps(data, sort_keys=True))
