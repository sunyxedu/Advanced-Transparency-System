"""Immutable wide-header storage, streaming state and retained proof queries.

Uses the existing bounded-object collector and anchor policy. Routing-pool
IDs are local scalar data, never external object-retention edges.
"""

from contextlib import contextmanager

import check_selective_packed_buffer as packed
import check_selective_buffer_tree as radix
import check_selective_retention as retained
import wide_pending_buffer as wide
import wide_buffer_tree as tree
from fusion_microtree import View


BASE_LEDGER = wide.Ledger


def header(p, body):
    assert type(body) is bytes and len(body) == p.header_bytes
    r = retained.Reader(p, body)
    owner, serial = r.words(2)
    selectors = r.words(p.selector_words)
    routing = r.take(p.micro.body_bytes)
    pages = []
    for _ in range(2):
        node, page, full, length = r.words(4)
        pages.append(packed.Descriptor(node, page, full, r.digest(), length, r.digest()))
    r.done()
    result = wide.Header(owner, serial, selectors, tuple(pages), routing)
    assert wide.bounded_header(p, result)
    return result


class Store(retained.Store):
    def children(self, obj, seen_directories=None, stop_frozen=False):
        if obj.tag == b'wide-header':
            h = header(self.p, obj.body)
            return tuple(digest for page in h.pages for digest in (page.root, page.tail_hash))
        return super().children(obj, seen_directories, stop_frozen)

    def detached(self):
        copied = super().detached()
        result = Store(self.p)
        result.__dict__.update(copied.__dict__)
        return result


class RecordingLedger(BASE_LEDGER):
    def __init__(self, p, store):
        super().__init__(p)
        self.store = store
        assert store.p is None or store.p is p
        store.p = p

    def hash(self, tag, body):
        digest = super().hash(tag, body)
        self.store.add(tag, body, digest)
        return digest


@contextmanager
def recording(store):
    """Single-threaded construction injection, including the long directory."""
    old_wide, old_packed = wide.Ledger, packed.Ledger
    wide.Ledger = packed.Ledger = lambda p: RecordingLedger(p, store)
    try:
        yield
    finally:
        wide.Ledger, packed.Ledger = old_wide, old_packed


class StreamingIndex(tree.Index):
    def __init__(self, word_bits, arity, b, t, store, profile=None):
        self.store = store
        with recording(store):
            super().__init__(word_bits, arity, b, t, profile)
        self.root_refs = retained.Recent(self.root_refs)

    def new_node(self, level, lo, inherited):
        with recording(self.store):
            return super().new_node(level, lo, inherited)

    def emit(self, node):
        super().emit(node)
        if not isinstance(self.headers, retained.Recent):
            self.headers = retained.Recent(self.headers)
        for part in (node.pending, node.directory):
            if not isinstance(part.checkpoints, retained.Recent):
                part.checkpoints = retained.Recent(part.checkpoints)
            if not isinstance(part.pages, retained.LivePages):
                part.pages = retained.LivePages(part.pages)
        node.pending.pages.prune(node.pending.base.page, node.pending.fresh.number)
        node.directory.pages.prune(node.directory.base.page, node.directory.fresh)
        self.store.work['changed_node_prunes'] += 1


class Archive(retained.Archive):
    def short_query(self, root, key):
        p = self.p
        h = header(p, self.store.get(root, b'wide-header').body)
        openings = []

        def fetch(slot):
            code, ordinal = p.selected(h.selectors, slot)
            assert code in (0, 1)
            desc = h.pages[code]
            group = ordinal//p.t
            assert group <= desc.full and ordinal < desc.prefix(p)
            length = p.t if group < desc.full else desc.tail_length
            hashed, chunk = self.store.entry_at(('short', desc.owner, desc.page, group, length))
            if group == desc.full:
                assert hashed == desc.tail_hash
            field = chunk.fields[ordinal % p.t]
            assert field.slot == slot and field.key is not None
            position = self.position(desc.root, desc.full, group) if group < desc.full else None
            openings.append(packed.Opening(0, chunk, position))
            return field.key, field.row

        lower, _ = View(p.micro, h.routing).query(key, fetch)
        answer = lower[1] if lower is not None and lower[0] == key else None
        return wide.Query(h, tuple(openings), answer)

    def prove(self, cp, slot):
        if slot >= cp.distinct:
            return radix.Proof(cp, ())
        ref, steps = cp.root, []
        for _ in range(cp.height+1):
            h = retained.node_header(self.p, self.store.get(ref.root, b'selective-radix-node-v1').body)
            assert (h.owner, h.hid) == (ref.owner, ref.hid)
            local = self.short_query(h.pending_root, slot)
            if local.answer is not None:
                steps.append(radix.Step(h, local, None))
                return radix.Proof(cp, tuple(steps))
            assert h.level > 0
            digit = (slot-h.lo) >> self.p.radix_shifts[h.level-1]
            opening = self.long_opening(h.directory_root, digit)
            steps.append(radix.Step(h, local, opening))
            ref = opening.field.child
            assert ref is not None
        raise AssertionError('missing retained assignment')
