"""Authenticate an additive column moment directly from rooted original chronological posting groups."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from io import BytesIO
from itertools import accumulate

from checkpoint_buffer import compact_ref
from compact_history_read import ref as read_ref
from margin_components import RangeGraph, zero_runs
import nested_postings as native
from packed_digit_runs import require
from rank_integer_flow import SparseClosure
from rank_page_cover import split_size


def uncertain(r):
    return 2 < r.count < r.last - r.first + 1


class Weights:
    def __init__(self, base, weights):
        self.base, self.weights = base, tuple(weights)
        require(all(type(v) is int for v in weights), "nonintegral column moment")
        self.sums = [0, *accumulate(weights)]
        self.changes = [0, *accumulate(a != b for a, b in zip(weights, weights[1:]))]

    def score(self, r):
        a, b, count = r.first - self.base, r.last - self.base + 1, r.count
        require(0 <= a < b <= len(self.weights), "native group outside original frame")
        if b - a == count:
            return self.sums[b] - self.sums[a]
        ends = self.weights[a] + self.weights[b - 1]
        if count == 2:
            return ends
        if self.changes[a + 1] == self.changes[b - 2]:
            return ends + (count - 2) * self.weights[a + 1]
        return None


def encode_tree(root, expand):
    if not expand(root.ref):
        return b""
    output = bytearray()
    def visit(node):
        if not expand(node.ref):
            output.extend(compact_ref(node.ref))
            return
        output.append(2)
        for child in node.children:
            visit(child)
    visit(root)
    return bytes(output)


def read_frontier(expected, inp):
    hidden = []
    def visit(depth):
        require(depth <= 65, "oversized original topology")
        tag = inp.read(1)
        if tag != b"\2":
            require(tag in (b"\0", b"\1"), "invalid original frontier")
            inp.seek(-1, 1)
            child = read_ref(inp)
            hidden.append(child)
            return child
        left, right = visit(depth + 1), visit(depth + 1)
        parent = native.join(left, right)
        require(left.count == split_size(parent.count), "wrong canonical original group shape")
        return parent
    require(visit(0) == expected, "invalid original moment proof")
    return hidden


def frontier(expected, data):
    if not data:
        return [expected]
    inp = BytesIO(data)
    hidden = read_frontier(expected, inp)
    require(not inp.read(1), "surplus native moment evidence")
    return hidden


def direct(root, positions):
    """The minimum explicit canonical frontier settling these actual zeros or ones from one root."""
    ordered = sorted(set(positions))
    def expand(r):
        i = bisect_left(ordered, r.first + 1)
        return uncertain(r) and i < len(ordered) and ordered[i] < r.last
    return encode_tree(root, expand)


def reported(hidden, p):
    lo, hi = 0, len(hidden)
    while lo < hi:
        mid = (lo + hi) // 2
        if hidden[mid].last < p:
            lo = mid + 1
        else:
            hi = mid
    if lo == len(hidden) or hidden[lo].first > p:
        return False
    ref = hidden[lo]
    if p == ref.first or p == ref.last or ref.count == ref.last - ref.first + 1:
        return True
    return None if uncertain(ref) else False


def native_moment(refs, base, weights, packets):
    """Return the actual weighted fanout. Inputs are source-approved full root refs and one packet per distinct ref."""
    w = Weights(base, weights)
    roots = Counter(refs.values())
    require(set(packets) <= roots.keys(), "unknown native group evidence")
    result = 0
    for ref, mult in roots.items():
        score = w.score(ref)
        require((score is None) == (ref in packets), "missing or unnecessary native group")
        if score is None:
            values = [w.score(v) for v in frontier(ref, packets[ref])]
            require(all(v is not None for v in values), "unresolved moment inside native header")
            score = sum(values)
        result += score * mult
    return result


def pack_moment(roots, base, weights):
    w = Weights(base, weights)
    unique = {n.ref: n for n in roots.values()}
    return {ref: encode_tree(root, lambda r: w.score(r) is None)
            for ref, root in unique.items() if w.score(ref) is None}


def raw_positions(node):
    if not uncertain(node.ref):
        r = node.ref
        if r.count == r.last - r.first + 1:
            yield from range(r.first, r.last + 1)
        else:
            yield r.first
            yield r.last
    else:
        for child in node.children:
            yield from raw_positions(child)


@dataclass
class Solution:
    cost: int
    side: tuple
    purchased: tuple
    complement: bool
    packets: dict
    graph_nodes: int
    graph_arcs: int
    label_work: int


def label_cost(bits, mode, width):
    if mode is None:
        return 0
    if mode == "bitmap":
        return (len(bits) + 7) // 8
    if mode == "runs":
        count = sum(x != y for x, y in zip(bits, bits[1:]))
    else:
        require(mode in ("ones", "zeros"), "invalid mask format")
        count = bits.count(int(mode == "ones"))
    return 4 + count * width


class Planner:
    def __init__(self, base, n, roots):
        self.base, self.n, self.roots = base, n, roots
        self.refs = {k: node.ref for k, node in roots.items()}
        self.actual = {}
        self.intervals = Counter()
        seen = set()
        for k, node in roots.items():
            r = node.ref
            r.encode()
            require(0 <= r.first - base <= r.last - base < n, "original group outside frame")
            if not uncertain(r):
                continue
            self.actual[k] = tuple(p - base for p in raw_positions(node) if r.first < p < r.last)
            if r in seen:
                continue
            seen.add(r)
            def price(v, top):
                if not uncertain(v.ref):
                    return
                x, y = v.children
                tariff = 1 + len(compact_ref(x.ref)) + len(compact_ref(y.ref))
                if not top:
                    tariff -= len(compact_ref(v.ref))
                self.intervals[v.ref.first + 1 - base, v.ref.last - base] += tariff
                price(x, False)
                price(y, False)
            price(node, True)

    def solve(self, key, targets, prices=None, *, complement=False, no_native=False, label_mode=None,
              fixed_side=None):
        """One common negative cut. Each independently priced bought term contributes its actual full fanout."""
        targets = set(targets)
        require(all(type(p) is int and 0 <= p < self.n for p in targets), "invalid query target")
        r = self.refs.get(key)
        if r is not None:
            fixed = [reported([r], self.base + p) for p in targets]
            require(not any(v is True for v in fixed), "queried zero is a native positive")
            targets = {p for p in targets if reported([r], self.base + p) is None}
        else:
            targets.clear()
        require(not targets.intersection(self.actual.get(key, ())), "claimed zero is an original occurrence")
        prices = [None] * self.n if prices is None else prices
        require(len(prices) == self.n and all(v is None or type(v) is int and v >= 0 for v in prices),
                "invalid independent column prices")
        model = SparseClosure()
        def vertex():
            return model.node(0)
        def arc(a, b):
            model.arcs.append((a, b))
        def weak(a, b):
            arc(b, a) if complement else arc(a, b)
        rows = {k: vertex() for k in self.actual}
        labels = [vertex() for _ in range(self.n)]
        width = max(1, ((self.n - 1).bit_length() + 7) // 8)
        constant = 0
        if label_mode in ("ones", "zeros"):
            charged_side = (label_mode == "ones") != complement
            constant = 4 + (0 if charged_side else self.n * width)
            for v in labels:
                model.costs[v] += width if charged_side else -width
        elif label_mode == "runs":
            constant = 4
            for x, y in zip(labels, labels[1:]):
                hi = model.node(2 * width)
                arc(x, hi)
                arc(y, hi)
                model.costs[x] -= width
                model.costs[y] -= width
        else:
            require(label_mode in (None, "bitmap"), "invalid mask tariff")
            if label_mode == "bitmap":
                constant = (self.n + 7) // 8
        downstream = RangeGraph(self.n, vertex, weak, labels)
        for k, positions in self.actual.items():
            r = self.refs[k]
            for p in positions:
                weak(labels[p], rows[k])
            zero_runs(r.first + 1 - self.base, r.last - self.base, positions,
                      lambda a, b: downstream.attach(rows[k], a, b))
        native_weights = []
        for label, price in zip(labels, prices, strict=True):
            if price is None:
                native_weights.append(label)
            else:
                gamma = model.node(-price)
                model.costs[label] += price
                arc(gamma, label)
                native_weights.append(gamma)
        out = RangeGraph(self.n, vertex, arc, native_weights)
        into = RangeGraph(self.n, vertex, lambda a, b: arc(b, a), native_weights)
        for (a, b), price in self.intervals.items():
            high, low = model.node(price), model.node(-price)
            into.attach(high, a, b)
            out.attach(low, a, b)
            arc(low, high)
            if no_native:
                arc(high, low)
        if targets:
            model.fixed.append((rows[key], complement))
            model.fixed.extend((labels[p], not complement) for p in targets)
        if fixed_side is not None:
            require(len(fixed_side) == self.n and all(b in (0, 1) for b in fixed_side), "invalid named cut")
            model.fixed.extend((v, bool(b) != complement) for v, b in zip(labels, fixed_side, strict=True))
        # Check feasibility explicitly. An unbreakable path from a forced one to a forced zero has no certificate.
        adjacency = [[] for _ in model.costs]
        for a, b in model.arcs:
            adjacency[a].append(b)
        reached = {a for a, v in model.fixed if v}
        todo = list(reached)
        while todo:
            for v in adjacency[todo.pop()]:
                if v not in reached:
                    reached.add(v)
                    todo.append(v)
        if any(a in reached and not v for a, v in model.fixed):
            return None
        objective, chosen = model.solve(())
        side = tuple(int(chosen[v] != complement) for v in labels)
        gamma = tuple(int(chosen[v]) for v in native_weights)
        bought = tuple(p for p in range(self.n) if chosen[labels[p]] and not gamma[p])
        packs = pack_moment(self.roots, self.base, gamma)
        cost = sum(len(v) for v in packs.values()) + sum(prices[p] for p in bought)
        hint = label_cost(side, label_mode, width)
        require(cost + hint == objective + constant,
                "native moment optimum disagrees with the actual transmitted evidence")
        return Solution(cost, side, bought, complement, packs, len(model.costs), len(model.arcs), hint)


def verify(refs, base, key, targets, side, purchased, complement, packets):
    """Purchased entries are independently authenticated (position, full fanout) values. No private matrix."""
    require(type(complement) is bool and all(type(b) is int and b in (0, 1) for b in side), "invalid cut")
    n = len(side)
    targets = set(targets)
    require(all(type(p) is int and 0 <= p < n and type(d) is int and 0 <= d <= len(refs)
                and side[p] != complement for p, d in purchased.items()), "unlicensed column contribution")
    channel = [int(b != complement and p not in purchased) for p, b in enumerate(side)]
    moment = native_moment(refs, base, channel, packets) + sum(purchased.values())
    if complement:
        moment = sum(r.count for r in refs.values()) - moment
    return check_quota(refs, base, key, targets, side, moment)


def check_quota(refs, base, key, targets, side, moment):
    """The caller must have independently verified the aggregate on these exact rooted groups."""
    n = len(side)
    targets = set(targets)
    weights = Weights(base, side)
    residual = moment
    lower = 0
    for k, r in refs.items():
        if not uncertain(r):
            residual -= weights.score(r)
            continue
        a, b = r.first + 1 - base, r.last - base
        residual -= side[a - 1] + side[b]
        outside = b - a - (weights.sums[b] - weights.sums[a])
        forced = max(0, r.count - 2 - outside)
        lower += forced
        if k == key and any(a <= p < b for p in targets):
            require(forced == 0, "some queried-row membership may remain")
    require(0 <= residual == lower, "column moment does not certify the quota")
    for p in targets:
        require(type(p) is int and 0 <= p < n, "invalid target")
        r = refs.get(key)
        fact = reported([r], base + p) if r is not None else False
        require(fact is False or (fact is None and side[p] == 1), "queried omission is not proved")
    return moment
