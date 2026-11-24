"""Shared candidate tests for genuine content hashes, salted positions and overlapping accepted contexts."""

from itertools import combinations
from math import comb, log2, perm
from heapq import heapify, heappop, heappush

from packed_digit_runs import require


def members(mask):
    while mask:
        item = mask & -mask
        yield item.bit_length() - 1
        mask ^= item


class Game:
    """An item has one distinct unknown value and may be uniquely identified in each listed match context."""
    def __init__(self, d, masks):
        require(type(d) is int and d >= 0, "invalid unknown population")
        self.d, self.full = d, (1 << d) - 1
        self.masks = tuple(masks)
        total = 0
        for v in self.masks:
            require(type(v) is int and 0 < v <= self.full, "invalid match context")
            total |= v
        require(total == self.full, "unmatchable required output")
        self.strategy = {}
        self.count = {0: 1}

    def paths(self, pending):
        if pending in self.count:
            return self.count[pending]
        best = 0
        for c, mask in enumerate(self.masks):
            value = sum(self.paths(pending ^ (1 << i)) for i in members(pending & mask))
            if value > best:
                best = value
                self.strategy[pending] = c
        self.count[pending] = best
        return best

    def capacity(self, domain, trials):
        require(0 <= self.d <= trials <= domain, "require D <= Q <= M")
        return comb(trials, self.d) * self.paths(self.full), perm(domain, self.d)

    def priced(self, domain, allowance, costs):
        """Upper and attained number of successful assignments per message for heterogeneous context costs."""
        require(len(costs) == len(self.masks) and all(type(w) is int and w > 0 for w in costs)
                and type(allowance) is int and allowance >= 0 and
                (not costs or allowance // min(costs) <= domain), "invalid weighted trial envelope")
        prev = [[0] * (1 << self.d) for _ in range(allowance + 1)]
        for q, row in enumerate(prev):
            row[0] = 1
            for pending in range(1, self.full + 1):
                best = 0
                for m, w in zip(self.masks, costs, strict=True):
                    if m & pending and w <= q:
                        before = prev[q - w]
                        best = max(best, before[pending] + sum(before[pending ^ (1 << i)] for i in members(m & pending)))
                row[pending] = best
        return prev[-1][self.full]

    def decode(self, order, trial):
        """The caller compares against licensed identifiers; it returns the matching identity or None."""
        self.paths(self.full)
        pending, found, calls = self.full, {}, 0
        used = set()
        for candidate in order:
            if not pending:
                break
            require(candidate not in used, "repeated candidate in a transversal plan")
            used.add(candidate)
            c = self.strategy[pending]
            target = trial(c, candidate)
            calls += 1
            if target is not None:
                require(type(target) is int and 0 <= target < self.d and (pending & self.masks[c]) >> target & 1,
                        "unavailable matching identity")
                found[target] = candidate
                pending ^= 1 << target
        return (tuple(found[i] for i in range(self.d)) if not pending else None), calls


def budget(domains, counts, trials):
    require(len(domains) == len(counts) and all(type(d) is int and type(m) is int and 0 < d <= m
                for m, d in zip(domains, counts, strict=True)) and type(trials) is int and trials >= sum(counts),
            "invalid bucket/trial envelope")
    if not counts:
        return 1
    a, b = 1, min(trials, max((m + d - 1) // d for m, d in zip(domains, counts, strict=True))) + 1
    while a + 1 < b:
        mid = (a + b) // 2
        if sum(min(m, d * mid) for m, d in zip(domains, counts, strict=True)) <= trials:
            a = mid
        else:
            b = mid
    return a


def geometry(domain, count, step):
    buckets = (domain + step - 1) // step
    # Byte-aligned low portions use at most seven extra bits per required item.
    low_bytes = max(0, ((buckets // count).bit_length() - 1 + 7) // 8)
    high_bits = ((buckets - 1) >> (8 * low_bytes)) + count
    return buckets, low_bytes, high_bits


def pack_class(domain, step, actual):
    count = len(actual)
    require(type(step) is int and step > 0 and count > 0 and len(set(actual)) == count
            and all(type(x) is int and 0 <= x < domain for x in actual),
            "invalid candidate class")
    if domain <= count * step:
        return b""
    number, width, high_bits = geometry(domain, count, step)
    chosen = {x // step for x in actual}
    # Add public dummy buckets so the number of selected buckets is known from the genuine target count.
    for i in range(number):
        if len(chosen) == count:
            break
        chosen.add(i)
    high = bytearray((high_bits + 7) // 8)
    low = bytearray()
    bound = (1 << (8 * width)) - 1
    for i, v in enumerate(sorted(chosen)):
        low.extend((v & bound).to_bytes(width, "big"))
        p = (v >> (8 * width)) + i
        high[p // 8] |= 1 << (p % 8)
    return bytes(low + high)


def unpack_class(domain, count, step, data):
    require(0 < count <= domain and step > 0 and type(data) is bytes, "invalid candidate class header")
    if domain <= count * step:
        require(not data, "unnecessary complete candidate class")
        return range(domain)
    number, width, high_bits = geometry(domain, count, step)
    stop = width * count
    require(len(data) == stop + (high_bits + 7) // 8, "wrong candidate class length")
    buckets = []
    for i, byte in enumerate(data[stop:]):
        for j in members(byte):
            p = 8 * i + j
            idx = len(buckets)
            require(p < high_bits and idx < count, "extra candidate high bit")
            low = int.from_bytes(data[idx * width:(idx + 1) * width], "big")
            v = ((p - idx) << (8 * width)) | low
            require(0 <= v < number and (not buckets or buckets[-1] < v), "unordered candidate bucket")
            buckets.append(v)
    require(len(buckets) == count, "missing candidate bucket")
    return (x for v in buckets for x in range(v * step, min((v + 1) * step, domain)))


def read_partition(domains, counts, trials, data, evaluate):
    """The evaluation callback records one identifier match in a licensed context, or returns None on a miss."""
    step = budget(domains, counts, trials)
    require(len(data) == len(counts), "incomplete class list")
    found, calls = [], 0
    for c, (m, d, wire) in enumerate(zip(domains, counts, data, strict=True)):
        hit = {}
        for x in unpack_class(m, d, step, wire):
            target = evaluate(c, x)
            calls += 1
            require(calls <= trials, "excess candidate trials")
            if target is not None:
                require(target not in hit, "duplicate candidate match")
                hit[target] = x
        require(len(hit) == d, "unverified/missing target")
        found.append(hit)
    return found, calls


def partition_lower(domains, counts, trials):
    """Small exact subset lower bound; do not enumerate all subsets for a large number of contexts."""
    total = sum(counts)
    best = 0.0
    for size in range(1, len(domains) + 1):
        for s in combinations(range(len(domains)), size):
            d = sum(counts[i] for i in s)
            bound = sum(log2(comb(domains[i], counts[i])) for i in s) - log2(comb(trials - total + d, d))
            best = max(best, bound)
    return best


def greedy_owners(d, masks):
    """Partition an overlapping roster by public maximum remaining set size with deterministic context ties."""
    masks = tuple(masks)
    require(type(d) is int and d >= 0 and all(type(v) is int and 0 < v < (1 << d) for v in masks),
            "invalid overlapping match roster")
    groups = [set(members(mask)) for mask in masks]
    owner_lists = [[] for _ in range(d)]
    for c, g in enumerate(groups):
        for i in g:
            require(i < d, "unknown target identity")
            owner_lists[i].append(c)
    heap = [(-len(g), c) for c, g in enumerate(groups)]
    heapify(heap)
    out = []
    assigned = 0
    while assigned < d:
        while heap and -heap[0][0] != len(groups[heap[0][1]]):
            heappop(heap)
        require(heap and heap[0][0] < 0, "unlicensed remaining identity")
        _, c = heappop(heap)
        found = tuple(sorted(groups[c]))
        changed = set()
        for i in found:
            for j in owner_lists[i]:
                groups[j].remove(i)
                changed.add(j)
        for j in changed:
            if groups[j]:
                heappush(heap, (-len(groups[j]), j))
        assigned += len(found)
        out.append((c, found))
    return out


def pack_greedy(domain, masks, values, trials):
    require(len(set(values)) == len(values), "overlap encoding requires distinct content identities")
    groups = greedy_owners(len(values), masks)
    counts = [len(ids) for _, ids in groups]
    step = budget([domain] * len(groups), counts, trials)
    return [pack_class(domain, step, [values[i] for i in ids]) for _, ids in groups]


def read_greedy(d, domain, masks, trials, wire, trial):
    groups = greedy_owners(d, masks)
    sets = [set(ids) for _, ids in groups]
    def owned(c, x):
        result = trial(groups[c][0], x)
        return result if result in sets[c] else None
    out, count = read_partition([domain] * len(groups), list(map(len, sets)), trials, wire, owned)
    outputs = {i: v for hit in out for i, v in hit.items()}
    require(set(outputs) == set(range(d)) and len(set(outputs.values())) == d, "incorrect shared payload identities")
    return tuple(outputs[i] for i in range(d)), count
