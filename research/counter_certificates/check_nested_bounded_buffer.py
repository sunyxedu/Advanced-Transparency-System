"""Exercise the sorted fallback after an unsuccessful draw and after a second exact collision."""

from dataclasses import replace
from hashlib import sha256

from check_vindex_history import rejected
from nested_buffer import EMPTY, Layout
import nested_bounded_buffer as bounded
from nested_postings import Node


class FixedDraw:
    def __init__(self, value):
        self.value, self.calls = value, 0

    def getrandbits(self, n):
        assert 0 <= self.value < 1 << n
        self.calls += 1
        return self.value


def check():
    base = Layout(128, 8, 10, 1)
    reads = 0
    for draw, wanted in ((1, (0, 2, 2)), ((1 << 118)+1, (0, 1, 2))):
        coins = FixedDraw(draw)
        archive = bounded.Archive(base, coins)
        state = bounded.State(1, EMPTY)
        modes = []
        for i, key in enumerate((0, 1, 1024, 20, 1024, 5, 7, 2)):
            child = Node.single(i, sha256(bytes([i])).digest())
            old = state
            op = archive.add(key, child)
            state = bounded.append(base, old, key, child.ref, op)
            assert state == archive.state
            modes.append(state.mode)
            if state.mode == 2:
                rejected(bounded.append, base, old, key, child.ref, replace(op, index=100))
            for q in (0, 1, 2, 3, 5, 7, 20, 1024, (1 << 128)-1):
                evidence = archive.lookup(q)
                hit = bounded.find(base, state, q, evidence)
                expect = archive.inner.groups.get(q)
                assert (hit.ref if hit else None) == (expect.root().ref if expect else None)
                if state.mode == 2:
                    rejected(bounded.find, base, state, q, replace(evidence, index=(evidence.index+1)%(state.header.lanes+1)))
                reads += 1
        assert tuple(modes[:3]) == wanted and coins.calls == 1
        assert len(archive.discharge()[0]) == 7
    return dict(reads=reads, epochs=2, maximum_draws=1)


if __name__ == "__main__":
    print(check())
