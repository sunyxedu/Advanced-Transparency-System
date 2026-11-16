"""Ordinary FIFO source with geometric anchors and finite public certificates.

Old *source* cuts remain answerable; discarded physical index roots do not.
Object ledgers hold weak references, so they cannot silently retain history.
Graph enumeration is diagnostic, not part of update/query work. This Python
model makes no durable storage, bounded reclamation latency or SOTA claim.
"""

from collections import Counter
from copy import deepcopy
from weakref import WeakValueDictionary

import cached_fifo_raw as ordinary
import fifo_buffer_archive as fifo
import fifo_transition as transition
import finite_delegation_certificates as finite
import sharded_fifo_raw as source
import source_checkpoint_certificates as certificates


class Ledger:
    """Creation counters plus weak observations of actually surviving objects."""

    def __init__(self):
        self.live = WeakValueDictionary()
        self.created = self.body_bytes = self.digest_bytes = self.peak_live = 0

    def append(self, value):
        self.created += 1
        self.body_bytes += len(value.body)
        self.digest_bytes += len(value.digest)
        self.live[id(value)] = value
        self.peak_live = max(self.peak_live, len(self.live))

    def __len__(self):
        # The writer uses allocation-count differences for reset costs.
        return self.created


class Writer(transition.Writer):
    def __init__(self, profile):
        assert profile.clamp == 1
        super().__init__(profile)
        self.headers, self.chunks, self.directories = Ledger(), Ledger(), Ledger()


def graph(roots):
    """Enumerate a real immutable graph; do not count allocation records."""
    pending, found = list(roots), {}
    while pending:
        item = pending.pop()
        if item is None or id(item) in found:
            continue
        found[id(item)] = item
        if type(item) is fifo.Header:
            pending.extend((item.chain, item.directory))
        elif type(item) is fifo.Directory:
            pending.extend(item.children)
        else:
            assert type(item) is fifo.Chunk
            pending.append(item.previous)
    return found


def measure(objects):
    stats = Counter()
    for item in objects.values():
        stats['objects'] += 1
        stats['body_bytes'] += len(item.body)
        stats['digest_bytes'] += len(item.digest)
        if type(item) is fifo.Header:
            stats['headers'] += 1
            stats['reference_slots'] += 2
        elif type(item) is fifo.Directory:
            stats['directories'] += 1
            stats['directory_slots'] += len(item.children)
            stats['reference_slots'] += len(item.children)
        else:
            stats['chunks'] += 1
            stats['chunk_pairs'] += len(item.pairs)
            stats['reference_slots'] += 1
    return dict(stats)


class Producer(source.Producer):
    def __init__(self, suite, mapper):
        # The source grammar's minimum freeze is 2; the only earlier cut is
        # the one-row genesis, already alone in its geometric band.
        assert suite.fifo.clamp == 1 and suite.selective['freeze'] == 2
        self.anchors, self.retired = {}, 0
        super().__init__(suite, mapper)
        self.ledgers = (self.index.headers, self.index.chunks, self.index.directories)

    def index_update(self, slot):
        if type(self.index) is transition.Writer:
            assert self.index.rows == 0
            self.index = Writer(self.suite.fifo)
        return self.index.append_proven(slot)

    def accept(self, cp, certification, fault=None):
        # No anchor or old-root deletion precedes actual certificate checking.
        super().accept(cp, certification, fault)
        band = cp.rows.bit_length()-1
        previous = self.anchors.get(band)
        self.anchors[band] = cp
        if previous is not None and previous.identity() != cp.identity():
            del self.roots[previous.identity()]
            self.retired += 1

    def selected(self, cp):
        self.original(cp)
        selected = self.anchors[cp.rows.bit_length()-1]
        assert cp.rows <= selected.rows < 2*cp.rows
        return selected

    def retained_accounting(self):
        """Expensive diagnostic including every current private control root."""
        roots = [snapshot.root for snapshot in self.roots.values()]
        mutable, controls = [], []
        if self.index is not None:
            roots.append(self.index.root.header)
            mutable.append(self.index.root)
        nodes, pending_pairs = 0, 0
        while mutable:
            node = mutable.pop()
            nodes += 1
            pending_pairs += len(node.pending)
            controls.extend((node.header, node.directory, node.chain, node.full))
            mutable.extend(node.children.values())
        objects = graph(roots)
        # A mutable child cache must not pin an older, invisible version.
        assert set(graph(controls)) <= set(objects)
        observed = {key for ledger in self.ledgers for key in ledger.live}
        assert set(objects) == observed
        keys = {cp.identity() for cp in self.anchors.values()}
        if self.pending is not None:
            keys.add(self.pending.identity())
        assert set(self.roots) == keys
        stats = measure(objects)
        stats.update(mutable_nodes=nodes, mutable_pending_pairs=pending_pairs,
                     retained_roots=len(self.roots), accepted_source_cuts=len(self.accepted),
                     retired_roots=self.retired, anchor_row_mass=sum(c.rows for c in self.anchors.values()),
                     created_objects=sum(x.created for x in self.ledgers),
                     created_body_bytes=sum(x.body_bytes for x in self.ledgers))
        return stats

    def detach(self):
        super().detach()
        self.poisoned = True


class Roster(certificates.Roster):
    # Chosen by pinned application code; the wire cannot select this class.
    checkpoint_type = ordinary.Snapshot


class OwnSourceIssuer(certificates.OwnSourceIssuer):
    roster_type = Roster

    def __init__(self, role, identity, capacity=256):
        if type(role) is not source.Auditor or type(identity) is not bytes or not identity:
            raise ValueError('FIFO own-source role')
        self.role = role
        self.signer = finite.Issuer(certificates.context(role.suite), identity.hex(), capacity)
        self.pin = deepcopy(self.signer.pin)
        self.roster = None


Reader = source.Reader
