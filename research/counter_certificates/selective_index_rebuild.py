"""Stream a certified current ordinal image without a trusted dense array.

Typed relation diagnostic. Upper pending maps belong to the caller's trusted
current role; bottom values must authenticate against that role's roots.
Output is provisional until full exhaustion. No source/publication protocol,
network decoder, security parameter estimate, or runtime benchmark is supplied.
"""

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256

import cached_selective_index as index
import merkle_ordinal_block as block
import selective_node_journal as undo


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


@dataclass(frozen=True)
class Conversion:
    before: index.Pin
    after: index.Pin


def next_profile(p, cut, generation):
    """Fresh finite diagnostic namespace; not a wider security-level claim."""
    assert type(generation) is int and 1 <= generation < p.counter_limit
    context = sha256(b'ats/selective-rebuild-layout/v1\0'+p.id+p.words(generation)).digest()
    return index.Profile(context, p.b, p.t, cut, p.counter_limit.bit_length())


def policy_cut(p, slots, exponent=1):
    assert type(slots) is int and 1 <= slots < p.counter_limit
    assert type(exponent) is int and 1 <= exponent <= 8
    target = max(4*p.b*p.t, p.t*slots.bit_length()**exponent)
    cut = (target-1).bit_length()
    assert cut < p.counter_limit.bit_length()
    return cut


def due_cut(p, slots, exponent=1):
    """Call after each new slot, including intermediate canonical source phases."""
    if slots == 0 or slots & (slots-1):
        return None
    cut = policy_cut(p, slots, exponent)
    return cut if cut > p.cut else None


def admitted(old, p):
    before = old.snapshot()
    assert type(p) is index.Profile and p.id != old.p.id
    assert (p.b, p.t, p.word_bytes, p.digest_bytes, p.counter_limit) == (
        old.p.b, old.p.t, old.p.word_bytes, old.p.digest_bytes, old.p.counter_limit)
    assert p.block_size >= 4*p.b*p.t
    assert before.slots <= p.spans[-1] and before.rows < p.counter_limit
    return before


def bulk(p, before, derived, provider, work, fault=None):
    """Private builder: only a completely checked caller may expose its result."""
    assert fault in (None, 'after_leaf', 'after_tree', 'after_stream')
    # Same Index control fields, without emitting an unused genesis checkpoint.
    result = (index.Writer if provider else index.Auditor).__new__(
        index.Writer if provider else index.Auditor)
    result.p, result.provider = p, provider
    result.objects = index.retained.Store(p) if provider else None
    result.block_versions = [] if provider else None
    result.work, result.events = work, Counter()
    result.ledger = index.Ledger(p, work, result.objects)
    result.nodes, result.rows, result.slots, result.next_header = [], before.rows, before.slots, 0
    result.pending, result.poisoned, result.detached = None, False, False
    cursor = 0

    def bottom(lo, height):
        nonlocal cursor
        with live(work, 'destination_hash_frames'):
            if lo >= before.slots:
                return None, p.block.empty[height]
            if height == 0:
                key, row = next(derived)
                assert type(key) is int and key == cursor == lo
                assert type(row) is int and 0 <= row < before.rows
                cursor += 1
                hashed = p.block.leaf(row, work)
                work['rebuild_bulk_leaves'] += 1
                return (block.Node(hashed, value=row) if provider else None), hashed
            left, left_hash = bottom(lo, height-1)
            right, right_hash = bottom(lo+(1 << (height-1)), height-1)
            hashed = p.block.branch(height, left_hash, right_hash, work)
            work['rebuild_bulk_branches'] += 1
            return (block.Node(hashed, left, right) if provider else None), hashed

    def visit(lo, level, cold_span=None):
        with live(work, 'destination_levels'):
            owner = len(result.nodes)
            assert owner < p.counter_limit and result.next_header < p.counter_limit
            if level == 0:
                span = p.block_size if cold_span is None else cold_span
                height = span.bit_length()-1
                store = block.Store(p.block, height) if provider else None
                node = index.Leaf(owner, lo, span, block.Pin(height, p.block.empty[height]), store)
                result.nodes.append(node)
                tree, hashed = bottom(lo, height)
                node.pin, node.highwater = block.Pin(height, hashed), before.rows
                if provider:
                    store.tree, store.pin = tree, node.pin
                    store.versions = [(node.pin, tree)]
                result.emit_leaf(node)
                work['rebuild_bulk_blocks'] += 1
                if fault == 'after_leaf':
                    raise RuntimeError('injected tentative leaf failure')
                return node
            node = index.radix.Node.__new__(index.radix.Node)
            node.owner, node.level, node.lo, node.span = owner, level, lo, p.spans[level]
            node.highwater, node.ref = before.rows, None
            with index.node_ledgers(result):
                node.pending = index.packed.Pending(p, owner)
                node.queues = index.radix.Queues(p)
            node.children = [None]*p.b
            result.nodes.append(node)
            initial = [None]*p.b
            for digit in range(p.b):
                child_lo = lo+digit*p.spans[level-1]
                work['rebuild_bulk_child_slots'] += 1
                if child_lo < before.slots:
                    child = visit(child_lo, level-1)
                    node.children[digit], initial[digit] = child.owner, child.ref
            with index.node_ledgers(result):
                node.directory = index.radix.Directory(p, owner, initial)
            node.journal = undo.Journal(node)
            work['initial_wrapped_cells'] += node.journal.work['initial_wrapped_cells']
            result.emit_upper(node)
            work['rebuild_bulk_upper_nodes'] += 1
            return node

    height = 0
    while p.spans[height] < before.slots:
        height += 1
    span = 1 << (max(1, before.slots)-1).bit_length() if height == 0 else None
    result.root = visit(0, height, span)
    if fault == 'after_tree':
        raise RuntimeError('injected tentative tree failure')
    assert cursor == before.slots
    sentinel = object()
    assert next(derived, sentinel) is sentinel  # Forces every late old-root check.
    if fault == 'after_stream':
        raise RuntimeError('injected post-stream tentative failure')
    result.pin = result.internal_pin()
    work['rebuild_completed_trees'] += 1
    return result


def build_writer(old, p, work=None):
    assert type(old) is index.Writer
    before = admitted(old, p)
    work = old.work if work is None else work
    derived = current_image(old, evidence(old), work)
    try:
        result = bulk(p, before, derived, True, work)
        assert old.snapshot() == before
        return result, Conversion(before, result.snapshot())
    finally:
        derived.close()


def audit_rebuild(old, p, claim, supplied, work=None, fault=None):
    """Return a separately prepared role, or None. Never install over old state."""
    assert type(old) is index.Auditor
    work = old.work if work is None else work
    derived = None
    try:
        before = admitted(old, p)
        assert type(claim) is Conversion and claim.before == before
        index.checked_pin(old.p, claim.before)
        index.checked_pin(p, claim.after)
        assert (claim.after.rows, claim.after.slots) == (before.rows, before.slots)
        derived = current_image(old, supplied, work)
        result = bulk(p, before, derived, False, work, fault)
        assert result.snapshot() == claim.after and old.snapshot() == before
        work['rebuild_accepted_claims'] += 1
        return result
    except Exception:
        work['rebuild_rejected_claims'] += 1
        return None
    finally:
        if derived is not None:
            derived.close()
