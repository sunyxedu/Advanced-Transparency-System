"""Jointly minimize hierarchical raw purchases and expansions of one native proof expression."""

from bisect import bisect_left
from collections import deque
from dataclasses import dataclass

from packed_digit_runs import require
from rank_integer_flow import SparseClosure


def reduced_closure(graph):
    """Propagate hard decisions, then remove unary terms that cannot affect the maximal optimum."""
    n = len(graph.costs)
    after = [[] for _ in range(n)]
    before = [[] for _ in range(n)]
    for a, b in graph.arcs:
        if a != b:
            after[a].append(b)
            before[b].append(a)
    state = [None] * n
    queue = deque(graph.fixed)
    while queue:
        i, value = queue.popleft()
        if state[i] is not None:
            require(state[i] == value, 'contradictory mandatory projection terms')
            continue
        state[i] = value
        queue.extend((j, value) for j in (after[i] if value else before[i]))
    incoming = [sum(state[j] is None for j in row) for row in before]
    outgoing = [sum(state[j] is None for j in row) for row in after]
    work = list(range(n))
    while work:
        i = work.pop()
        if state[i] is not None:
            continue
        if not outgoing[i] and graph.costs[i] <= 0:
            # Selecting an unencumbered nonpositive term can only enable its dependents.
            state[i] = True
        elif not incoming[i] and graph.costs[i] > 0:
            # Nobody needs this strictly positive term. Its successors may be selected independently.
            state[i] = False
        else:
            continue
        for j in before[i]:
            if state[j] is None:
                outgoing[j] -= 1
                if not outgoing[j]:
                    work.append(j)
        for j in after[i]:
            if state[j] is None:
                incoming[j] -= 1
                if not incoming[j]:
                    work.append(j)
    reduced = SparseClosure()
    ids = {i: reduced.node(graph.costs[i]) for i, value in enumerate(state) if value is None}
    reduced.arcs = [(ids[i], ids[j]) for i in ids for j in after[i] if state[j] is None]
    if ids:
        _, chosen = reduced.solve(())
        for i, j in ids.items():
            state[i] = chosen[j]
    price = sum(c for c, v in zip(graph.costs, state, strict=True) if v)
    return price, state, len(ids), len(reduced.arcs)


def exact_raw(cover, bought):
    """Cheapest encoding that yields exactly these original positions at replay threshold zero."""
    n = cover.root.end
    require(all(type(p) is int and 0 <= p < n for p in bought), 'raw purchase position out of bounds')
    counts = [0]
    for p in range(n):
        counts.append(counts[-1] + (p in bought))
    out = bytearray()

    def visit(v):
        count = counts[v.end] - counts[v.start]
        if not count:
            out.extend(b'S')
        elif count == v.end - v.start and v.all_action == 'full':
            out.extend(cover._full(v.start, v.end))
        else:
            out.extend(b'F')
            visit(v.left)
            visit(v.right)
    visit(cover.root)
    return bytes(out)


@dataclass(slots=True)
class Terms:
    tree: object
    root: int
    required: set
    purchases: dict

    @classmethod
    def ordered(cls, view):
        # P is the detached wire's literal-backed occurrence opcode; even occurrences
        # for different keys can bind the same bought raw position.
        uses = {i: int.from_bytes(v.prefix[1:], 'big') for i, v in enumerate(view.tree.nodes)
                if v.prefix is not None and v.prefix[:1] == b'P'}
        return cls(view.tree, view.root, set(view.bounds), uses)

    def prune(self):
        """Discard optional subtrees dominated by an opaque reference even with every raw row free."""
        from dual_native_cut import Expressions
        tree = Expressions()
        compulsory = self.tree.ancestors(self.required)
        required = set()
        uses = {}
        def visit(i):
            orig = self.tree.nodes[i]
            if i not in compulsory and orig.opaque is not None and len(orig.opaque) == orig.closed:
                return tree.add(orig.opaque)
            j = tree.add(orig.opaque, orig.prefix, tuple(visit(c) for c in orig.children))
            if i in self.required:
                required.add(j)
            if i in self.purchases:
                uses[j] = self.purchases[i]
            return j
        root = visit(self.root)
        return Terms(tree, root, required, uses)

    def emit(self, expanded):
        out = bytearray()
        stack = [self.root]
        while stack:
            i = stack.pop()
            v = self.tree.nodes[i]
            if i in expanded:
                require(v.prefix is not None, 'unavailable native expansion')
                out.extend(v.prefix)
                stack.extend(reversed(v.children))
            else:
                require(v.opaque is not None, 'unavailable native reference')
                out.extend(v.opaque)
        return bytes(out)

    def fixed(self, bought):
        """Native-only DP, independent of the joint cut. Returns the actually used raw leaves."""
        required = self.tree.ancestors(self.required)
        costs = []
        mode = []
        for i, v in enumerate(self.tree.nodes):
            stop = len(v.opaque) if v.opaque is not None and i not in required else None
            run = None
            if (v.prefix is not None and (i not in self.purchases or self.purchases[i] in bought)
                    and all(costs[c] is not None for c in v.children)):
                run = len(v.prefix) + sum(costs[c] for c in v.children)
            expand = run is not None and (stop is None or run < stop)
            mode.append(expand)
            costs.append(run if expand else stop)
        require(costs[self.root] is not None, 'mandatory native term cannot be licensed')
        seen = set()
        stack = [self.root]
        while stack:
            i = stack.pop()
            if mode[i]:
                seen.add(i)
                stack.extend(self.tree.nodes[i].children)
        packet = self.emit(seen)
        require(len(packet) == costs[self.root], 'native response disagrees with independent DP')
        return packet, {self.purchases[i] for i in seen if i in self.purchases}


@dataclass(slots=True)
class Plan:
    raw: bytes
    native: bytes
    bought: frozenset
    used: frozenset
    vertices: int
    implications: int
    live_vertices: int
    live_arcs: int


@dataclass(slots=True)
class Cluster:
    top: object
    fork: object
    first: int
    last: int
    stop: object
    kids: tuple
    some: int
    complete: int
    price: int


def purchase_clusters(graph, cover, positions, decisions):
    """Collapse empty branches and unary chains of the RFC tree induced by relevant positions."""
    def visit(top, first, last):
        v = top
        depth = 0
        block_price, stop = v.full, v
        while v.left is not None:
            mid = bisect_left(positions, v.right.start, first, last)
            if first < mid < last:
                break
            v = v.left if mid == last else v.right
            depth += 1
            if 2 * depth + v.full < block_price:
                block_price, stop = 2 * depth + v.full, v

        if v.left is None:
            require(last == first + 1 and positions[first] == v.start, 'wrong contractible RFC leaf')
            decision = graph.node(block_price - 1)
            decisions[v.start] = decision
            return Cluster(top, v, first, last, stop, (), decision, decision, block_price)
        left = visit(v.left, first, mid)
        right = visit(v.right, mid, last)
        fork_price = 2 * depth + 1 + left.price + right.price
        price = min(fork_price, block_price)
        some = graph.node(2 * (depth + 1))
        complete = graph.node(price - fork_price)
        graph.arcs.extend(((left.some, some), (right.some, some),
                           (complete, left.complete), (complete, right.complete)))
        return Cluster(top, v, first, last, stop if block_price <= fork_price else None,
                       (left, right), some, complete, price)

    return visit(cover.root, 0, len(positions)) if positions else None


def emit_clusters(cover, cluster, positions, selected):
    if cluster is None:
        return b'S', frozenset()
    count = [0]
    for p in positions:
        count.append(count[-1] + (p in selected))
    out = bytearray()
    bought = set()

    def visit(v):
        size = count[v.last] - count[v.first]
        if not size:
            out.extend(b'S')
            return
        stop = v.stop if size == v.last - v.first else None
        target = v.fork if stop is None else stop
        def descend(node):
            if node is target:
                if stop is not None:
                    out.extend(cover._full(stop.start, stop.end))
                    bought.update(range(stop.start, stop.end))
                else:
                    out.extend(b'F')
                    for child in v.kids:
                        visit(child)
            elif target.start < node.right.start:
                out.extend(b'F')
                descend(node.left)
                out.extend(b'S')
            else:
                out.extend(b'FS')
                descend(node.right)
        descend(v.top)

    visit(cluster)
    return bytes(out), frozenset(bought)


def solve(cover, required, terms=None, *, sparse=True, raw_weight=1, native_weight=1):
    """Exact combined raw and native wire bytes, before optional whole-message compression."""
    require(type(raw_weight) is int and raw_weight > 0 and type(native_weight) is int and native_weight > 0,
            'invalid positive wire weights')
    graph = SparseClosure()
    pos = {}

    def raw(v):
        if v.left is None:
            vertex = graph.node(v.full - 1)
            pos[v.start] = vertex
            return vertex, vertex
        left_any, left_all = raw(v.left)
        right_any, right_all = raw(v.right)
        # Replacing one skip by a fork and two skips costs two bytes.
        some = graph.node(2)
        all_children_price = 1 + v.left.all_cost + v.right.all_cost
        # Only a fully acquired interval can redeem its block's discount.
        complete = graph.node(-max(0, all_children_price - v.full))
        graph.arcs.extend(((left_any, some), (right_any, some),
                           (complete, left_all), (complete, right_all)))
        return some, complete

    positions = sorted(set(required).union(terms.purchases.values() if terms else ()))
    require(all(type(p) is int and 0 <= p < cover.root.end for p in positions), 'invalid raw position')
    if sparse:
        clusters = purchase_clusters(graph, cover, positions, pos)
    else:
        raw(cover.root)
    require(all(p in pos for p in required), 'missing mandatory original position')
    graph.fixed.extend((pos[p], True) for p in required)
    graph.costs = [fee * raw_weight for fee in graph.costs]
    constant = raw_weight
    decisions = []
    if terms is not None:
        nodes = terms.tree.nodes
        require(0 <= terms.root < len(nodes) and all(
            (v.parent is None) == (i == terms.root) for i, v in enumerate(nodes)),
            'expected one rooted native expression')
        opaque = [len(v.opaque) if v.opaque is not None else 0 for v in nodes]
        constant += native_weight * opaque[terms.root]
        # A selected expansion replaces its opaque term by a prefix and opaque children.
        for i, v in enumerate(nodes):
            fee = (len(v.prefix) + sum(opaque[c] for c in v.children) - opaque[i]
                   if v.prefix is not None else 0)
            decisions.append(graph.node(native_weight * fee))
        for i, v in enumerate(nodes):
            x = decisions[i]
            if v.parent is not None:
                graph.arcs.append((x, decisions[v.parent]))
            if v.prefix is None:
                graph.fixed.append((x, False))
            if v.opaque is None:
                if v.parent is None:
                    graph.fixed.append((x, True))
                else:
                    graph.arcs.append((decisions[v.parent], x))
            if i in terms.purchases:
                p = terms.purchases[i]
                require(p in pos and v.prefix is not None, 'invalid purchase dependency')
                graph.arcs.append((x, pos[p]))
        graph.fixed.extend((decisions[i], True) for i in terms.required)
    price, chosen, live, arcs = reduced_closure(graph)
    require(all(not chosen[a] or chosen[b] for a, b in graph.arcs)
            and all(chosen[i] == state for i, state in graph.fixed),
            'incompatible native proof and mandatory raw purchases')
    selected = frozenset(p for p, i in pos.items() if chosen[i])
    if sparse:
        raw_packet, bought = emit_clusters(cover, clusters, positions, selected)
        require(bought.intersection(positions) == selected, 'purchased tracked positions differ')
    else:
        bought = selected
        raw_packet = exact_raw(cover, bought)
    expanded = {i for i, x in enumerate(decisions) if chosen[x]}
    native = terms.emit(expanded) if terms is not None else b''
    used = frozenset(terms.purchases[i] for i in expanded if i in terms.purchases) if terms else frozenset()
    require(raw_weight * len(raw_packet) + native_weight * len(native) == constant + price and used <= bought,
            'minimum cut differs from emitted evidence')
    return Plan(raw_packet, native, bought, used, len(graph.costs), len(graph.arcs), live, arcs)
