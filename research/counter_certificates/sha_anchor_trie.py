"""Minimize a literal compression proof over a previously authenticated, depth-typed prefix trie."""

from math import inf

from packed_digit_runs import require


def optimize(parent, block_price, start_price, endpoint_price, required):
    """Child index names its incoming edge. Endpoint price inf means the state has no known right anchor."""
    n = len(parent)
    required = frozenset(required)
    require(n and parent[0] == -1 and len(block_price) == len(start_price) == len(endpoint_price) == n
            and all(type(b) is int and 0 <= b < i for i, b in enumerate(parent[1:], 1))
            and all(0 <= x < inf for x in (*block_price, *start_price))
            and all(0 <= x for x in endpoint_price) and all(0 < i < n for i in required),
            "invalid typed compression trie or tariffs")
    children = [[] for _ in parent]
    for i in range(1, n):
        children[parent[i]].append(i)
    totals = [None] * n
    groups = [None] * n
    use_children = [None] * n
    for v in reversed(range(n)):
        without = sum(totals[u][0] for u in children[v]) if all(u not in required for u in children[v]) else inf
        selected = set()
        cost = 0
        best_extra = (inf, None)
        for u in children[v]:
            skip = totals[u][0]
            take = block_price[u] + totals[u][1]
            if u in required or take < skip:
                selected.add(u)
                cost += take
            else:
                cost += skip
                if take < inf and take - skip < best_extra[0]:
                    best_extra = take - skip, u
        if not selected:
            extra, u = best_extra
            cost += extra
            if u is not None:
                selected.add(u)
        groups[v] = selected
        # An outgoing verified child gives v backward support. Its starting digest is needed only
        # if v's incoming edge was not selected to compute that digest in the forward direction.
        with_outgoing = (cost + min(start_price[v], endpoint_price[v]), cost)
        without_outgoing = (without, without + endpoint_price[v])
        totals[v] = tuple(min(a, b) for a, b in zip(without_outgoing, with_outgoing))
        use_children[v] = tuple(b < a for a, b in zip(without_outgoing, with_outgoing))
    require(totals[0][0] < inf, "no authenticated right endpoint for a required compression")
    edges, anchors, raw_states = set(), set(), set()
    work = [(0, False)]
    while work:
        v, incoming = work.pop()
        selected = groups[v] if use_children[v][incoming] else ()
        if selected and not incoming:
            target = anchors if endpoint_price[v] < start_price[v] else raw_states
            target.add(v)
        elif incoming and not selected:
            anchors.add(v)
        for u in children[v]:
            take = u in selected
            if take:
                edges.add(u)
            work.append((u, take))
    return totals[0][0], edges, anchors, raw_states
