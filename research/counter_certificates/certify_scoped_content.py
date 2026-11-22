"""Certify cold page-content bounds for independently replayable consecutive VM groups."""

from dataclasses import dataclass

from packed_digit_runs import require
from scoped_parallel_partition import _limits, history


def components(spans):
    out = []
    for lo, hi in sorted(spans):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return tuple(out)


@dataclass(frozen=True)
class Graph:
    left: tuple
    offsets: tuple
    tails: tuple
    heads: tuple
    initial: int
    mandatory: int
    connected: tuple
    colors: tuple
    pieces: tuple

    @classmethod
    def prepare(cls, rows, cycles, max_cycles, max_pages):
        left = tuple(_limits(rows, cycles, max_cycles, max_pages))
        spans, initial, _ = history(rows)
        initial = set(initial.values())
        colors = {}
        for lo, hi, content in spans:
            if content not in initial:
                colors.setdefault(content, []).append((lo, hi))
        tails, heads, offsets = [], [], [0]
        for y in range(len(left)):
            for x in range(left[y], y):
                tails.append(x)
                heads.append(y)
            offsets.append(len(tails))

        def hit_edges(lo, hi):
            # A unique first cut of this component is reached from before lo.
            for y in range(lo, hi):
                if left[y] >= lo:
                    break
                for x in range(left[y], lo):
                    yield offsets[y] + x - left[y]

        connected = [0] * len(tails)
        labels, pieces, mandatory = [], [], 0
        for label in sorted(colors):
            runs = components(colors[label])
            if any(left[hi] >= lo for lo, hi in runs):
                mandatory += 1
            elif len(runs) == 1:
                for edge in hit_edges(*runs[0]):
                    connected[edge] += 1
            else:
                labels.append(label)
                pieces.append(tuple(tuple(hit_edges(*run)) for run in runs))
        return cls(left, tuple(offsets), tuple(tails), tuple(heads), len(initial), mandatory,
                   tuple(connected), tuple(labels), tuple(pieces))

    def edges(self, cuts):
        last = 0
        out = []
        for y in cuts:
            require(type(y) is int and last < y < len(self.left) and self.left[y] <= last,
                    "infeasible worker boundary")
            out.append(self.offsets[y] + last - self.left[y])
            last = y
        require(last == len(self.left) - 1, "partial worker partition")
        return set(out)

    def content_count(self, cuts):
        selected = self.edges(cuts)
        multiple = sum(any(not selected.isdisjoint(piece) for piece in color) for color in self.pieces)
        return self.initial + self.mandatory + sum(self.connected[e] for e in selected) + multiple

    def path(self, prices, blocked=()):
        n = len(self.left) - 1
        distance, count, parent = [None] * (n+1), [0] * (n+1), [0] * (n+1)
        distance[0] = 0
        for y in range(1, n+1):
            best = None
            for edge in range(self.offsets[y], self.offsets[y+1]):
                x = self.tails[edge]
                if distance[x] is None or edge in blocked:
                    continue
                score = (distance[x] + prices[edge], count[x] + 1, x)
                if best is None or score < best:
                    best = score
            if best is not None:
                distance[y], count[y], parent[y] = best
        if distance[n] is None:
            return None, ()
        y, cuts = n, []
        while y:
            cuts.append(y)
            y = parent[y]
        return distance[n], tuple(reversed(cuts))

    def rational(self, denominator, weights):
        require(type(denominator) is int and denominator > 0 and len(weights) == len(self.pieces),
                "invalid price dimensions")
        prices = [denominator * c for c in self.connected]
        for color, entries in zip(self.pieces, weights, strict=True):
            require(len(color) == len(entries) and all(type(v) is int and v >= 0 for v in entries)
                    and sum(entries) <= denominator, "infeasible component prices")
            for piece, value in zip(color, entries, strict=True):
                for edge in piece:
                    prices[edge] += value
        return prices

    def bounds(self, denominator, weights, cuts):
        prices = self.rational(denominator, weights)
        cost, _ = self.path(prices)
        lower = self.initial + self.mandatory + (cost + denominator-1)//denominator
        return lower, self.content_count(cuts)


def _flow_model(graph):
    import numpy as np
    from scipy.sparse import coo_matrix

    m, n, colors = len(graph.tails), len(graph.left)-1, len(graph.colors)
    variables = m + colors
    erow, ecol, evals = [], [], []
    for edge, (x, y) in enumerate(zip(graph.tails, graph.heads, strict=True)):
        erow.extend((x, y))
        ecol.extend((edge, edge))
        evals.extend((1, -1))
    eq = coo_matrix((evals, (erow, ecol)), shape=(n+1, variables)).tocsr()
    rhs = np.zeros(n+1)
    rhs[0], rhs[n] = 1, -1
    grow, gcol, gvalues, p = [], [], [], 0
    for c, items in enumerate(graph.pieces):
        for piece in items:
            grow.extend([p] * len(piece))
            gcol.extend(piece)
            gvalues.extend([1] * len(piece))
            grow.append(p)
            gcol.append(m+c)
            gvalues.append(-1)
            p += 1
    matrix = coo_matrix((gvalues, (grow, gcol)), shape=(p, variables)).tocsr()
    return eq, rhs, matrix, np.asarray((*graph.connected, *([1]*colors)), dtype=float)


def linear_prices(graph, denominator=1 << 20):
    """Use a floating point relaxation only to propose prices for the exact integer verifier."""
    if not graph.pieces:
        return (), ()
    import numpy as np
    from scipy.optimize import linprog

    eq, rhs, matrix, objective = _flow_model(graph)
    m = len(graph.tails)
    solve = linprog(objective, A_ub=matrix, b_ub=np.zeros(matrix.shape[0]),
                    A_eq=eq, b_eq=rhs, bounds=(0, None), method="highs")
    require(solve.success, "unable to obtain fractional price suggestions")
    k, weights = 0, []
    for group in graph.pieces:
        remaining, values = denominator, []
        for _ in group:
            value = min(remaining, max(0, int(-solve.ineqlin.marginals[k] * denominator)))
            values.append(value)
            remaining -= value
            k += 1
        weights.append(tuple(values))
    # A supported origin-to-terminal path often supplies a stronger feasible schedule.
    supported = {i for i, v in enumerate(solve.x[:m]) if v < 1e-8}
    _, cuts = graph.path(graph.rational(denominator, weights), supported)
    return tuple(weights), cuts


def mixed_integer_path(graph, *, seconds=90):
    """A feasible incumbent may improve the upper bound. No solver-supplied lower bound is trusted."""
    if not graph.pieces:
        return ()
    import numpy as np
    from scipy.optimize import Bounds, LinearConstraint, milp

    eq, rhs, components, objective = _flow_model(graph)
    m, colors = len(graph.tails), len(graph.colors)
    solution = milp(objective, integrality=np.r_[np.zeros(m), np.ones(colors)],
                    bounds=Bounds(0, 1), constraints=(LinearConstraint(eq, rhs, rhs),
                                                      LinearConstraint(components, -np.inf, 0)),
                    options=dict(time_limit=seconds, mip_rel_gap=0.0))
    if solution.x is None:
        return ()
    forbidden = set()
    for value, pieces in zip(solution.x[m:], graph.pieces, strict=True):
        if value < .5:
            for edges in pieces:
                forbidden.update(edges)
    return graph.path(graph.connected, forbidden)[1]


def certify(graph, candidates=(), denominator=1 << 20):
    weights, support = linear_prices(graph, denominator)
    prices = graph.rational(denominator, weights)
    _, rounded_path = graph.path(prices)
    options = [rounded_path, *candidates]
    if support:
        options.append(support)
    cuts = min(options, key=lambda p: (graph.content_count(p), len(p), tuple(p)))
    lo, hi = graph.bounds(denominator, weights, cuts)
    return dict(denominator=denominator, weights=weights, cuts=cuts, lower=lo, upper=hi,
                initial=graph.initial, mandatory=graph.mandatory, disconnected=len(graph.pieces))


def compact_decision(graph, denominator, weights, upper, *, state_limit=30000000):
    """Exact no-witness audit using a reused bit for each live content label and integer arrays."""
    import heapq
    import numpy as np
    prices = graph.rational(denominator, weights)
    require(type(upper) is int and upper >= 0 and denominator*(upper + len(graph.pieces) + 1)
            + sum(prices) < 1 << 62, "compact decision exceeds signed integer capacity")
    k = len(graph.left)-1
    if not k:
        return ("exhausted" if upper <= graph.initial else "exists"), 0
    outgoing, hit = [[] for _ in graph.left], [[] for _ in prices]
    for e, x in enumerate(graph.tails):
        outgoing[x].append(e)
    ranges = []
    for c, group in enumerate(graph.pieces):
        edges = {e for piece in group for e in piece}
        start, stop = min(graph.heads[e] for e in edges), max(graph.tails[e] for e in edges)
        if start <= stop:
            ranges.append((start, stop, c))
        for e in edges:
            hit[e].append(c)
    live = [dict() for _ in graph.left]
    active, available = [], list(range(64))
    for start, stop, c in sorted(ranges):
        while active and active[0][0] < start:
            _, bit = heapq.heappop(active)
            heapq.heappush(available, bit)
        if not available:
            return "width", 0
        bit = heapq.heappop(available)
        heapq.heappush(active, (stop, bit))
        for x in range(start, stop+1):
            live[x][c] = bit

    suffix = [0]*len(graph.left)
    for x in reversed(range(k)):
        suffix[x] = min(prices[e] + suffix[graph.heads[e]] for e in outgoing[x])
    # At each vertex, an optimistic refund for an already purchased color is the
    # sum of its component prices that any future arc can still collect.
    lasts = [[max(graph.tails[e] for e in piece) for piece in group] for group in graph.pieces]
    credit = []
    for x, labels in enumerate(live):
        chunks = {}
        for c, bit in labels.items():
            amt = sum(w for w, end in zip(weights[c], lasts[c], strict=True) if end >= x)
            if amt:
                table = chunks.setdefault(bit//8, [0]*8)
                table[bit%8] = amt
        lookups = []
        for j, table in chunks.items():
            costs = [0]
            for v in table:
                costs += [val+v for val in costs]
            lookups.append((j*8, np.asarray(costs, dtype=np.int64)))
        credit.append(lookups)

    bits8 = np.asarray([i.bit_count() for i in range(256)], dtype=np.int64)
    def bit_counts(v):
        if hasattr(np, "bitwise_count"):
            return np.bitwise_count(v).astype(np.int64)
        return bits8[v.view(np.uint8).reshape(-1,8)].sum(axis=1)

    pending = [[] for _ in graph.left]
    pending[0].append((np.zeros(1, dtype=np.uint64),
                       np.asarray([graph.initial+graph.mandatory], dtype=np.int64)))
    examined = 0
    for x in range(k):
        if not pending[x]:
            continue
        masks = np.concatenate([v[0] for v in pending[x]])
        costs = np.concatenate([v[1] for v in pending[x]])
        pending[x].clear()
        order = np.argsort(masks)
        masks, costs = masks[order], costs[order]
        starts = np.r_[0, np.flatnonzero(masks[1:] != masks[:-1])+1]
        masks, costs = masks[starts], np.minimum.reduceat(costs, starts)
        examined += len(masks)
        if state_limit is not None and examined > state_limit:
            return "limit", examined
        bound = denominator*costs + suffix[x]
        for shift, table in credit[x]:
            bound -= table[(masks >> shift) & 255]
        keep = bound <= denominator*(upper-1)
        masks, costs = masks[keep], costs[keep]
        if not len(masks):
            continue
        for e in outgoing[x]:
            y = graph.heads[e]
            here, dest = live[x], live[y]
            already = sum(1 << here[c] for c in hit[e] if c in here)
            carried = sum(1 << bit for c, bit in here.items() if c in dest)
            added = sum(1 << dest[c] for c in hit[e] if c in dest)
            new_costs = costs + graph.connected[e] + len(hit[e]) - bit_counts(masks & np.uint64(already))
            use = new_costs < upper
            if np.any(use):
                if y == k:
                    return "exists", examined
                new_masks = (masks[use] & np.uint64(carried)) | np.uint64(added)
                pending[y].append((new_masks, new_costs[use]))
    return "exhausted", examined
