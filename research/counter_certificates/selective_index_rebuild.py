"""Stream a certified current ordinal image without a trusted dense array.

Typed relation diagnostic. Upper pending maps belong to the caller's trusted
current role; bottom values must authenticate against that role's roots.
Output is provisional until full exhaustion. No source/publication protocol,
network decoder, security parameter estimate, or runtime benchmark is supplied.
"""

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass

import cached_selective_index as index
import merkle_ordinal_block as block


@dataclass(frozen=True)
class BlockStart:
    owner: int
    lo: int
    span: int
    pin: block.Pin


@contextmanager
def live(work, name):
    key = 'rebuild_live_'+name
    work[key] += 1
    work['rebuild_max_'+name] = max(work['rebuild_max_'+name], work[key])
    try:
        yield
    finally:
        work[key] -= 1


def evidence(writer, work=None):
    """Yield one block header, then one word per bottom leaf, in interval order."""
    assert type(writer) is index.Writer and writer.provider
    pin = writer.snapshot()
    work = Counter() if work is None else work

    def values(tree, height):
        with live(work, 'provider_hash_frames'):
            if height == 0:
                work['rebuild_provided_values'] += 1
                yield None if tree is None else tree.value
            else:
                yield from values(None if tree is None else tree.left, height-1)
                yield from values(None if tree is None else tree.right, height-1)

    def visit(node):
        if type(node) is index.Leaf:
            work['rebuild_provided_blocks'] += 1
            yield BlockStart(node.owner, node.lo, node.span, node.pin)
            assert node.store.pin == node.pin
            yield from values(node.store.tree, node.pin.height)
        else:
            for owner in node.children:
                if owner is not None:
                    yield from visit(writer.nodes[owner])

    yield from visit(writer.root)
    assert writer.snapshot() == pin


def current_image(role, supplied, work=None):
    """Derive sorted (slot, ordinal) pairs; callers MUST exhaust before publishing.

No supplied upper state is accepted. This generator may fail after yielding
data, including data shadowed by an authenticated upper pending entry.
"""
    pin = role.snapshot()
    work = role.work if work is None else work
    tokens = iter(supplied)

    def take():
        work['rebuild_tokens_attempted'] += 1
        try:
            return next(tokens)
        except StopIteration as exc:
            raise ValueError('truncated bottom stream') from exc

    def bottom(node):
        start = take()
        assert type(start) is BlockStart
        assert all(type(x) is int for x in (start.owner, start.lo, start.span))
        block.checked(role.p.block, start.pin)
        assert start == BlockStart(node.owner, node.lo, node.span, node.pin)

        def fold(lo, height):
            with live(work, 'source_hash_frames'):
                if height == 0:
                    row = take()
                    assert row is None or type(row) is int and 0 <= row < pin.rows
                    work['rebuild_scanned_bottom_slots'] += 1
                    hashed = role.p.block.leaf(row, work)
                    if row is not None:
                        assert lo < pin.slots
                        yield lo, row
                    return hashed
                left = yield from fold(lo, height-1)
                right = yield from fold(lo+(1 << (height-1)), height-1)
                return role.p.block.branch(height, left, right, work)

        hashed = yield from fold(node.lo, node.pin.height)
        assert hashed == node.pin.root
        work['rebuild_verified_blocks'] += 1

    def visit(node):
        with live(work, 'source_levels'):
            if type(node) is index.Leaf:
                yield from bottom(node)
                return

            def children():
                for owner in node.children:
                    work['rebuild_child_slots'] += 1
                    if owner is not None:
                        yield from visit(role.nodes[owner])

            def pending():
                # Already ordered private-container iterator; not a sorting step.
                for key in node.pending.keys:
                    field = node.pending.values[node.pending.handles[key]]
                    work['rebuild_pending_entries'] += 1
                    yield key, field.row

            lower, upper = children(), pending()
            try:
                low, high = next(lower, None), next(upper, None)
                while low is not None or high is not None:
                    work['rebuild_merge_emits'] += 1
                    if high is None or low is not None and low[0] < high[0]:
                        yield low
                        low = next(lower, None)
                    else:
                        same = low is not None and low[0] == high[0]
                        if same:
                            assert low[1] < high[1]
                        yield high
                        high = next(upper, None)
                        if same:
                            low = next(lower, None)
            finally:
                lower.close()
                upper.close()

    derived = visit(role.root)
    try:
        count = 0
        for key, row in derived:
            assert type(key) is int and key == count and key < pin.slots
            assert type(row) is int and 0 <= row < pin.rows
            count += 1
            work['rebuild_derived_slots'] += 1
            yield key, row
        assert count == pin.slots
        sentinel = object()
        assert next(tokens, sentinel) is sentinel
        assert role.snapshot() == pin
        work['rebuild_complete_streams'] += 1
    finally:
        derived.close()
