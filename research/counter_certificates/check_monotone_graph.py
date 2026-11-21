"""Compare merged endpoint proofs with full positive-graph scans on growing pointer histories."""

from hashlib import sha256
import json
from random import Random

from monotone_graph import Archive, Layout, read, verify
from packed_digit_runs import require


class Rules:
    layout = Layout(sha256(b'positive graph diagnostics').digest(), 8)

    def deps(self, i, v):
        require(type(v) is bytes and len(v) == 3, 'invalid test cell')
        return () if not v[0] else (v[0]-1,)

    def extension(self, i, old, new):
        self.deps(i, new)
        require(old is None or old[:2] == new[:2] and old[2] in (0, new[2]), 'changed sealed field')

    def check(self, i, cell, opened):
        for j in self.deps(i, cell):
            other = opened.get(j)
            require(j < i and other is not None and other[2] == cell[1] != 0, 'missing positive backlink value')


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError('invalid graph evidence accepted')


def check():
    g, rng = Archive(Rules()), Random(21847)
    snapshots = [g.root]
    records = []
    joins = points = 0
    for i in range(1, 46):
        parent = rng.randrange(i-1) if i > 1 else None
        edits = {i-1: bytes([0 if parent is None else parent+1, 0 if parent is None else parent+1, 0])}
        if parent is not None and not g.cells[parent][2]:
            edits[parent] = g.cells[parent][:2] + bytes([parent+1])
        old, cert = g.update(edits)
        assert verify(g.rules, snapshots[-1], g.root, cert) == len(old)
        snapshots.append(g.root)
        records.append(old)
        for j in set((0, i-1, rng.randrange(i))):
            before = {}
            for delta in records[j:i]:
                for index, body in delta.items():
                    before.setdefault(index, body)
            merged = g.certify_since(snapshots[j], before)
            assert verify(g.rules, snapshots[j], g.root, merged) == len(before)
            joins += 1
        wanted = set(rng.randrange(90) for _ in range(5))
        assert read(g.layout, g.root, wanted, g.opening(wanted)) == {q:g.cells.get(q) for q in wanted}
        points += len(wanted)
        for index, body in g.cells.items():
            g.rules.check(index, body, g.cells)
    saved = g.root
    reject(lambda: g.update({51:bytes([201, 1, 0])}))
    reject(lambda: g.update({0:bytes([0, 0, 222])}))
    assert g.root == saved
    verify(g.rules, saved, saved, g.certify_since(saved, {}))
    reject(lambda: read(g.layout, saved, [4], g.opening([4, 5])))
    reject(lambda: read(g.layout, saved, [4], g.opening([4])+b'\0'))
    rules = Rules()
    rules.layout = Layout(sha256(b'dense native graph batch').digest(), 8)
    batch = Archive(rules)
    calls = 0
    def counted(left, right):
        nonlocal calls
        calls += 1
        return Layout.join(left, right)
    batch.layout.join = counted
    batch.update({i:bytes([0,i,0]) for i in reversed(range(256))})
    assert calls == 4*(256-1)
    return dict(updates=len(records), checked_merged_intervals=joins, checked_point_positions=points,
                dense_batch_checked_hashes=calls)


if __name__ == '__main__':
    print(json.dumps(check()))
