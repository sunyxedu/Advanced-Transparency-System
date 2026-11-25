"""Balance the work of actual point proofs within an already minimum historical digest cache."""

from collections import defaultdict
from heapq import heapify, heappop, heappush

from packed_digit_runs import require


def worst_chain_batch(length, retained, requests):
    if not (0 <= retained <= length and requests >= 0):
        raise ValueError("invalid chain or batch size")
    q, remainder = divmod(length - retained, retained + 1)
    gaps = min(requests, retained + 1)
    return gaps * q + min(gaps, remainder)


def balanced_positions(length, retained):
    if not 0 <= retained <= length:
        raise ValueError("invalid cache allocation to chain")
    q, extra = divmod(length - retained, retained + 1)
    at = 0
    for i in range(retained):
        at += q + int(i >= retained + 1 - extra)
        yield at
        at += 1


def coextensive_chains(plan, rows, periods):
    """Decompose immutable equal-lifetime edges into vertex-disjoint longest descending paths."""
    lifetime = dict(zip(rows, periods, strict=True))
    successor = {}
    incoming = set()
    depth = {}
    for physical in range(1, len(plan.hashes) + 1):
        v = plan.id_by_old[physical]
        if v not in lifetime:
            continue
        peer = [c for c in plan.pairs[v] if lifetime.get(c) == lifetime[v]] if v < plan.branch_rows else []
        depth[v] = 1
        if peer:
            child = max(peer, key=depth.__getitem__)
            require(child not in incoming, "a native expression has two simultaneous parents")
            successor[v] = child
            incoming.add(child)
            depth[v] += depth[child]
    groups = defaultdict(list)
    for v in rows:
        if v in incoming:
            continue
        chain = [v]
        while chain[-1] in successor:
            chain.append(successor[chain[-1]])
        groups[lifetime[v]].append(chain)
    return groups


def _allocate(lengths, total):
    """Minimize the largest projected single-point cost at a fixed class-wide word count."""
    low, high = -1, max(lengths)
    while high - low > 1:
        middle = (low + high) // 2
        if sum(n // (middle + 1) for n in lengths) <= total:
            high = middle
        else:
            low = middle
    counts = [n // (high + 1) for n in lengths]
    spare = total - sum(counts)
    if spare:
        heap = [(-(n // (counts[i] + 1)), i) for i, n in enumerate(lengths) if counts[i] < n]
        heapify(heap)
        while spare:
            _, i = heappop(heap)
            counts[i] += 1
            spare -= 1
            if counts[i] < lengths[i]:
                heappush(heap, (-(lengths[i] // (counts[i] + 1)), i))
    return counts


def balance(groups, rows, retained, *, pool=False):
    before = dict(zip(rows, retained, strict=True))
    kept = set()
    for chains in groups.values():
        counts = [sum(before[i] for i in chain) for chain in chains]
        if pool:
            counts = _allocate([len(chain) for chain in chains], sum(counts))
        for chain, k in zip(chains, counts, strict=True):
            kept.update(chain[i] for i in balanced_positions(len(chain), k))
    require(len(kept) == sum(retained), "chain allocation changed historical capacity")
    return bytearray(i in kept for i in rows)


def point_work(plan, kept_rows):
    """Evaluate every possible native cold point path, including a concrete maximizing name's leaf."""
    n = len(plan.hashes)
    fresh, worst, totals, leaves, witness = ([0] * n for _ in range(5))
    for physical in range(1, n + 1):
        i = plan.id_by_old[physical]
        if i >= plan.branch_rows:
            fresh[i] = int(i not in kept_rows)
            leaves[i], witness[i] = 1, i
            continue
        left, right = plan.pairs[i]
        if i not in kept_rows:
            fresh[i] = 1 + fresh[left] + fresh[right]
        leaves[i] = leaves[left] + leaves[right]
        totals[i] = totals[left] + totals[right] + leaves[left] * fresh[right] + leaves[right] * fresh[left]
        a, b = worst[left] + fresh[right], worst[right] + fresh[left]
        worst[i], witness[i] = (a, witness[left]) if a >= b else (b, witness[right])
    return [(worst[h-1], totals[h-1], leaves[h-1], witness[h-1]) if h else (0, 0, 0, None)
            for h in plan.root_ids]
