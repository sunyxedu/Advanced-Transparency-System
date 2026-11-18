"""Compare the sibling-free write relation to full table recomputation."""

from hashlib import sha256
from random import Random

from balance_radix import BalanceRadix, Head, WritePath
from balance_radix_archive import Directory
from packed_digit_runs import require


class FullTables:
    def __init__(self, layout):
        self.layout = layout
        self.children = {}

    def path(self, key):
        digits = self.layout.shifts(key)
        states, tables = [], []
        live = bool(self.children)
        for level, slot in enumerate(digits):
            row = self.children.get(digits[:level], {})
            if live:
                tables.append(tuple(sorted(row.items())))
            state = row.get(slot, self.layout.default(level))
            live = slot in row
            states.append(state)
        return WritePath(tuple(states[:-1]), states[-1]), tuple(tables)

    def put(self, key, head):
        digits = self.layout.shifts(key)
        state = head
        for level in reversed(range(self.layout.depth)):
            row = self.children.setdefault(digits[:level], {})
            row[digits[level]] = state
            state = self.layout.group.zero
            for j, value in row.items():
                inc = self.layout.contribution(level, j, value)
                state = self.layout.group.add(state, inc)
        return state


def test_full_tables():
    rng = Random(431)
    openings = 0
    for width, bits in [(3, 3), (7, 2), (10, 3), (32, 4), (256, 5)]:
        layout = BalanceRadix(width, bits)
        full = FullTables(layout)
        compact = Directory(layout)
        heads = {}
        root = layout.group.zero
        keys = [rng.getrandbits(width) for _ in range(16)]
        keys += [1 << i for i in range(0, width, max(1, width//10))]
        keys += [0, keys[0]^1]
        for ordinal in range(1, 82):
            key = rng.choice(keys)
            old, _ = full.path(key)
            digest = sha256(str(ordinal).encode()).digest()
            head = Head(ordinal, 1 + (old.head.count if old.head else 0), digest)
            computed = layout.update_states(root, key, old, head)[0]
            root = full.put(key, head)
            assert compact.put(key, head) == old
            heads[key] = head
            assert computed == compact.root.state == root
            for q in [key, rng.choice(keys), rng.getrandbits(width)]:
                _, table = full.path(q)
                assert compact.open(q) == table
                assert layout.open(root, q, table) == heads.get(q)
                openings += 1
        nodes = [compact.root]
        total = 0
        while nodes:
            node = nodes.pop()
            total += 1
            if node.children:
                assert node is compact.root or len(node.children.edges) >= 2
                nodes.extend(edge.node for edge in node.children.edges)
        assert total <= 2*len(heads)
    return openings


def test_interior_reads():
    layout = BalanceRadix(2, 1)
    G = layout.group
    first = Head(1, 1, bytes([1])*32)
    second = Head(2, 1, bytes([2])*32)
    # The first event claims an interior balance containing the future sibling.
    # The two terminal postings are chronological and the final balance opens.
    future = layout.contribution(1, 1, second)
    root = layout.update_states(G.zero, 0, WritePath((future,), None), first)[0]
    root = layout.update_states(root, 1, WritePath((G.zero,), None), second)[0]
    full = FullTables(layout)
    full.put(0, first)
    assert full.put(1, second) == root
    for q, value in [(0, first), (1, second), (2, None)]:
        assert layout.open(root, q, full.path(q)[1]) == value
    # Omitting a terminal posting from its opened table changes the root relation.
    _, tables = full.path(1)
    try:
        layout.open(root, 1, (tables[0], tables[1][:1]))
    except ValueError:
        return
    require(False, "omitted terminal posting accepted")


if __name__ == "__main__":
    print("reference openings", test_full_tables())
    test_interior_reads()
