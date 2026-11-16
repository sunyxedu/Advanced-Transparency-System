"""Cached wide fusion routing with independently verified bottom overwrites.

The selected verifier backend is pinned by application code and its profile.
All original index roots are retained here; reclamation is a separate gate.
"""

from contextlib import contextmanager

import cached_selective_index as base
import check_selective_packed_buffer as packed
import wide_buffer_tree as tree
import wide_node_journal as undo
import wide_pending_buffer as pending
import wide_retention as retained


Pin, Proof, Update, Bottom, Leaf = base.Pin, base.Proof, base.Update, base.Bottom, base.Leaf
checked_pin = base.checked_pin


class Profile(tree.Profile):
    def __init__(self, context, degree, packing, cut, address_bits=24, word_bits=256, arity=4):
        assert type(context) is bytes and len(context) == 32
        assert type(address_bits) is int and 8 <= address_bits <= 56
        assert type(cut) is int and 1 <= cut < address_bits
        self.setup_hashes, self.building = 0, True
        super().__init__(word_bits, arity, degree, packing)
        assert 1 << cut >= degree and word_bits >= address_bits
        self.cut, self.block_size, self.counter_limit = cut, 1 << cut, (1 << address_bits)-1
        self.identity += b'\0wide-cached-selective-block/v1\0'+context+bytes((cut, address_bits))
        self.nil = self.hash(b'nil', b'')
        self.id = self.hash(b'profile-id', b'')
        spans, shifts = [self.block_size], [cut]
        bits = degree.bit_length()-1
        while spans[-1]*degree <= 1 << address_bits:
            spans.append(spans[-1]*degree)
            shifts.append(shifts[-1]+bits)
        self.spans, self.radix_shifts = tuple(spans), tuple(shifts)
        self.block = base.BlockProfile(self)
        self.building = False

    def hash(self, tag, body):
        if self.building:
            self.setup_hashes += 1
        return super().hash(tag, body)


class Ledger(pending.Ledger):
    def __init__(self, p, work, archive):
        super().__init__(p)
        self.work, self.archive = work, archive

    def hash(self, tag, body):
        before = self.bytes
        result = super().hash(tag, body)
        self.work['hash_calls'] += 1
        self.work['hash_input_bytes'] += self.bytes-before
        if self.archive is not None:
            self.archive.add(tag, body, result)
        return result


class Index(base.Index):
    store_type, ledger_type = retained.Store, Ledger
    node_type, journal_type = tree.Node, undo.Journal

    @contextmanager
    def node_ledgers(self):
        old_wide, old_packed = pending.Ledger, packed.Ledger
        pending.Ledger = packed.Ledger = lambda p: Ledger(p, self.work, self.objects)
        try:
            yield
        finally:
            pending.Ledger, packed.Ledger = old_wide, old_packed

    def make_archive(self, objects, block_versions):
        return Archive(self.p, objects, block_versions)


class Writer(Index, base.Writer):
    def __init__(self, profile):
        Index.__init__(self, profile, True)


class Auditor(Index, base.Auditor):
    def __init__(self, profile):
        Index.__init__(self, profile, False)


class Archive(base.Archive):
    upper_type = retained.Archive

    def pending_row(self, local, slot):
        return local.answer


def verify(p, pin, slot, proof, work=None):
    return base.verify(p, pin, slot, proof, work, pending_verifier=pending.verify)
