"""Read native and independently licensed column contributions with a single binary omission cut."""

from collections import Counter
from io import BytesIO
from struct import pack, unpack

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from margin_native_moment import Weights, check_quota, label_cost, read_frontier, reported
from packed_digit_runs import require
from rank_page_cover import Directory, split_size
from rfc_catalog_query import inclusion_path, verify_inclusion


def leaf(base, i, count):
    return TreeHash.leaf(b"MWdeg001" + pack(">QI", base + i, count))


def path_count(n, i):
    depth = 0
    while n > 1:
        cut = split_size(n)
        if i < cut:
            n = cut
        else:
            n, i = n - cut, i - cut
        depth += 1
    return depth


class Fanout:
    """Enrollment requires trusted whole-frame counts. A raw CT root does not authenticate this index."""
    def __init__(self, base, counts):
        self.base, self.counts = base, counts
        tree = Directory(TreeHash, True)
        for i, c in enumerate(counts):
            tree.append_leaf(leaf(base, i, c))
        self.cut = tree.at(len(counts))

    def open(self, i):
        return pack(">II", i, self.counts[i]) + b"".join(inclusion_path(self.cut, i))


def label_wire(labels):
    bits = bytearray((len(labels) + 7) // 8)
    for p, b in enumerate(labels):
        bits[p // 8] |= b << (p % 8)
    candidates = [caps.encode([0, bytes(bits)])]
    candidates.extend(caps.encode([tag + 1, [i for i, v in enumerate(labels) if v == tag]]) for tag in (0, 1))
    return min(candidates, key=len)


def labels_from(n, wire):
    tag, data = caps.decode(wire)
    if tag == 0:
        require(type(data) is bytes and len(data) == (n + 7) // 8
                and (n % 8 == 0 or data[-1] >> (n % 8) == 0), "invalid cut bitmap")
        return tuple(data[i // 8] >> (i % 8) & 1 for i in range(n))
    require(tag in (1, 2) and type(data) is list and data == sorted(set(data))
            and all(type(v) is int and 0 <= v < n for v in data), "invalid sparse cut bitmap")
    chosen = set(data)
    return tuple(tag - 1 if i in chosen else 2 - tag for i in range(n))


def order(ref):
    return ref.first, ref.last, ref.count, ref.root


def encode(solution, fan=None):
    require(not solution.purchased or fan is not None, "independent fanout authorizations unavailable")
    groups = b"".join(solution.packets[r] for r in sorted(solution.packets, key=order))
    parts = [fan.open(p) for p in solution.purchased]
    return caps.encode([b"MWcut001", solution.complement, label_wire(solution.side), parts, groups])


def read(refs, base, n, key, targets, packet, *, independent_root=None):
    tag, complement, hint, points, groups = caps.decode(packet)
    require(tag == b"MWcut001" and type(complement) is bool and type(points) is list and type(groups) is bytes,
            "wrong native scalar certificate")
    side = labels_from(n, hint)
    return _parts(refs, base, n, key, targets, side, complement, points, groups, independent_root)


def _parts(refs, base, n, key, targets, side, complement, points, groups, independent_root):
    numbered = {}
    for part in points:
        require(independent_root is not None and type(part) is bytes and len(part) >= 8, "unlicensed fanout")
        p, c = unpack(">II", part[:8])
        require(p < n and p not in numbered and side[p] != complement and c <= len(refs)
                and len(part) == 8 + 32 * path_count(n, p), "invalid independently licensed column")
        verify_inclusion(n, p, leaf(base, p, c), independent_root, tuple(part[i:i + 32] for i in range(8, len(part), 32)))
        numbered[p] = c
    channel = Weights(base, [int(v != complement and i not in numbered) for i, v in enumerate(side)])
    multiplicity = Counter(refs.values())
    source = BytesIO(groups)
    partial = sum(numbered.values())
    for r in sorted(multiplicity, key=order):
        val = channel.score(r)
        if val is None:
            opened = [channel.score(child) for child in read_frontier(r, source)]
            require(all(v is not None for v in opened), "unverified native scalar contribution")
            val = sum(opened)
        partial += val * multiplicity[r]
    require(not source.read(1), "surplus native group entries")
    moment = sum(r.count for r in refs.values()) - partial if complement else partial
    return check_quota(refs, base, key, targets, side, moment)


MODES = ("bitmap", "zeros", "ones", "runs")


def bounded_width(n):
    require(type(n) is int and 0 < n < 1 << 32, "unsupported frame size")
    return max(1, ((n - 1).bit_length() + 7) // 8)


def encode_exact(solution, mode, fan=None, *, goals=None):
    n = len(solution.side)
    width = bounded_width(n)
    labels = solution.side
    flags = (16 if mode == "named" else MODES.index(mode)) | (int(solution.complement) << 2)
    if mode == "named":
        members = set(goals)
        require(all((p in members) == bool(bit) for p, bit in enumerate(labels)), "different named query cut")
        hint = b""
    elif mode == "bitmap":
        hint = bytearray((n + 7) // 8)
        for i, bit in enumerate(labels):
            hint[i // 8] |= bit << (i % 8)
    else:
        if mode == "runs":
            flags |= labels[0] << 3
            indices = [i for i in range(1, n) if labels[i] != labels[i - 1]]
        else:
            indices = [i for i, bit in enumerate(labels) if bit == int(mode == "ones")]
        hint = pack(">I", len(indices)) + b"".join(i.to_bytes(width, "big") for i in indices)
    require(len(hint) == (0 if mode == "named" else label_cost(labels, mode, width)), "wrong exact label charge")
    require(not solution.purchased or fan is not None, "missing independent fanout basis")
    points = b"".join(fan.open(p) for p in solution.purchased)
    groups = b"".join(solution.packets[r] for r in sorted(solution.packets, key=order))
    return b"MWcost01" + bytes([flags]) + hint + pack(">I", len(solution.purchased)) + points + groups


def read_exact(refs, base, n, key, targets, packet, *, independent_root=None):
    inp = BytesIO(packet)
    def take(count):
        data = inp.read(count)
        require(len(data) == count, "truncated scalar certificate")
        return data
    require(take(8) == b"MWcost01", "wrong exact scalar certificate")
    width = bounded_width(n)
    flags = take(1)[0]
    mode = "named" if flags in (16, 20) else MODES[flags & 3]
    require(mode == "named" or flags < (16 if mode == "runs" else 8), "noncanonical label tag")
    if mode == "named":
        members = set(targets)
        side = [int(p in members) for p in range(n)]
    elif mode == "bitmap":
        bits = take((n + 7) // 8)
        require(not n % 8 or bits[-1] >> (n % 8) == 0, "trailing label bits")
        side = [bits[i // 8] >> (i % 8) & 1 for i in range(n)]
    else:
        count = int.from_bytes(take(4), "big")
        require(count <= n, "excessive label index count")
        indices = [int.from_bytes(take(width), "big") for _ in range(count)]
        require((not indices or indices[-1] < n) and all(x < y for x, y in zip(indices, indices[1:])),
                "noncanonical label index list")
        if mode == "runs":
            require(not indices or indices[0] > 0, "invalid label change at zero")
            changes = set(indices)
            bit = flags >> 3
            side = []
            for i in range(n):
                bit ^= i in changes
                side.append(bit)
        else:
            bit = int(mode == "ones")
            side = [1 - bit] * n
            for i in indices:
                side[i] = bit
    count = int.from_bytes(take(4), "big")
    require(count <= n, "excessive purchased columns")
    points, previous = [], -1
    for _ in range(count):
        encoded = take(4)
        p = int.from_bytes(encoded, "big")
        require(previous < p < n, "invalid purchased-column order")
        previous = p
        points.append(encoded + take(4 + 32 * path_count(n, p)))
    return _parts(refs, base, n, key, targets, side, bool(flags & 4), points, inp.read(), independent_root)


def best_exact(planner, key, goals, prices, fan, *, no_native=False, orientations=(False, True)):
    """Optimize the actual deterministic packet length, including its binary labels and each separate dated point."""
    size = planner.n
    width = bounded_width(size)
    output = None
    solves = 0
    goals = set(goals)
    named = tuple(int(i in goals) for i in range(size))
    def consider(candidate):
        nonlocal output
        for mode in ((*MODES, "named") if candidate.side == named else MODES):
            estimate = 13 + candidate.cost + (0 if mode == "named" else label_cost(candidate.side, mode, width))
            if output is None or estimate < output[0]:
                output = (estimate, candidate, mode)
    # With a genuinely unresolved target, labels must have at least one 0 and 1: its row has a real residual positive.
    ref = planner.refs.get(key)
    mixed = ref is not None and any(reported([ref], p + planner.base) is None for p in goals)
    for rev in orientations:
        cheapest = planner.solve(key, goals, prices, complement=rev, no_native=no_native)
        solves += 1
        if cheapest is None:
            continue
        consider(cheapest)
        if output[0] > 13 + cheapest.cost:
            fixed = planner.solve(key, goals, prices, complement=rev, no_native=no_native, fixed_side=named)
            solves += 1
            if fixed is not None:
                consider(fixed)
        for mode in ("ones", "zeros", "runs"):
            lower = 13 + cheapest.cost + 4 + width * int(mixed)
            if output[0] <= lower:
                break
            chosen = planner.solve(key, goals, prices, complement=rev, no_native=no_native, label_mode=mode)
            assert chosen is not None
            solves += 1
            consider(chosen)
    if output is None:
        return None
    expected, chosen, form = output
    packet = encode_exact(chosen, form, fan, goals=goals)
    require(len(packet) == expected, "receiver encoding differs from the mincut price")
    return packet, chosen, form, solves
