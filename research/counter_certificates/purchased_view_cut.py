"""Jointly minimize hierarchical raw purchases and expansions of one native proof expression."""

from dataclasses import dataclass

from packed_digit_runs import require
from rank_integer_flow import SparseClosure


def exact_raw(cover, bought):
    """Cheapest encoding that yields exactly these original positions at replay threshold zero."""
    n = len(cover.rows)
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


def solve(cover, required, terms=None):
    """Exact combined raw and native wire bytes, before optional whole-message compression."""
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

    raw(cover.root)
    require(all(p in pos for p in required), 'missing mandatory original position')
    graph.fixed.extend((pos[p], True) for p in required)
    constant = 1
    decisions = []
    if terms is not None:
        nodes = terms.tree.nodes
        require(0 <= terms.root < len(nodes) and all(
            (v.parent is None) == (i == terms.root) for i, v in enumerate(nodes)),
            'expected one rooted native expression')
        opaque = [len(v.opaque) if v.opaque is not None else 0 for v in nodes]
        constant += opaque[terms.root]
        # A selected expansion replaces its opaque term by a prefix and opaque children.
        for i, v in enumerate(nodes):
            fee = (len(v.prefix) + sum(opaque[c] for c in v.children) - opaque[i]
                   if v.prefix is not None else 0)
            decisions.append(graph.node(fee))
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
    price, chosen = graph.solve(())
    require(all(not chosen[a] or chosen[b] for a, b in graph.arcs)
            and all(chosen[i] == state for i, state in graph.fixed),
            'incompatible native proof and mandatory raw purchases')
    bought = frozenset(p for p, i in pos.items() if chosen[i])
    expanded = {i for i, x in enumerate(decisions) if chosen[x]}
    raw_packet = exact_raw(cover, bought)
    native = terms.emit(expanded) if terms is not None else b''
    used = frozenset(terms.purchases[i] for i in expanded if i in terms.purchases) if terms else frozenset()
    require(len(raw_packet) + len(native) == constant + price and used <= bought,
            'minimum cut differs from emitted evidence')
    return Plan(raw_packet, native, bought, used, len(graph.costs), len(graph.arcs))
