"""Check that verified rekeying preserves every pending head and bounds each lookup to one slot."""

from dataclasses import replace
from hashlib import sha256
from itertools import combinations
from random import Random

from check_vindex_history import rejected
from nested_buffer import EMPTY, Layout
import nested_perfect_buffer as perfect
from nested_postings import Node


def check():
    rng = Random(61119)
    small = Layout(8, 2, 3, 1)
    pairs = 0
    for x, y in combinations(range(32), 2):
        failed = sum(perfect.unique_tags(small.salted(a), (x, y)) is None for a in range(1, 256, 2))
        assert failed <= 128*2/(1 << small.bits)
        pairs += 1
    admissions = queries = changes = trials = 0
    for width, capacity, bits in ((16, 2, 3), (32, 4, 5), (64, 8, 7), (256, 16, 9)):
        base = Layout(width, capacity, bits, 1)
        for epoch in range(50):
            model = perfect.Archive(base, rng)
            state = perfect.State(base.a, EMPTY)
            keys = list(range(capacity)) if epoch % 2 else [rng.randrange(1+capacity//2) for _ in range(capacity)]
            for i, key in enumerate(keys):
                child = Node.single(i, sha256(bytes([i, key])).digest())
                op = model.add(key, child)
                old = state
                state = perfect.append(base, old, key, child.ref, op)
                assert state == model.state
                if op.change is not None:
                    rejected(perfect.append, base, old, key, child.ref,
                             replace(op, change=replace(op.change, salt=old.salt)))
                    rejected(perfect.append, base, old, key, child.ref, replace(op, change=None))
                for q in (*range(capacity+2), rng.getrandbits(width)):
                    slots = tuple(base.salted(state.salt).slots(state.header, q))
                    assert len(slots) <= 1
                    hit = perfect.find(base, state, q, model.lookup(q))
                    group = model.inner.groups.get(q)
                    assert (hit.ref if hit else None) == (group.root().ref if group else None)
                    queries += 1
                admissions += 1
            payloads, _ = model.discharge()
            assert set(k for k, _ in payloads) == set(keys)
            changes += model.rebuilds
            trials += model.draws
    assert trials >= changes > 0
    return dict(admissions=admissions, exact_queries=queries, rekeys=changes, candidate_salts=trials,
                enumerated_collision_pairs=pairs)


if __name__ == "__main__":
    print(check())
