"""Own-source cached selective auditing using private freshness receipts.

Public checkpoints and historical proofs are the existing cached source
format. MAC keys/versions are per auditor, and do not enter public roots.
Finite correctness diagnostic; mixed hash widths and no durable recovery.
"""

from dataclasses import dataclass
import json

import cached_selective_source as base
import check_selective_raw as raw
import current_row_receipts as mac
import current_value_refresh as copies
import refreshed_fifo_raw as refreshed
import sharded_fifo_raw as source


@dataclass(frozen=True)
class Value:
    slot: int
    ordinal: int
    old: bytes


@dataclass(frozen=True)
class PlainOpening:
    slot: int
    ordinal: int
    payload: bytes


class CurrentValues:
    """Untrusted provider rows/digests; no current Merkle path maintenance."""

    def __init__(self, profile):
        self.profile, self.rows, self.slots, self.values = profile, 0, 0, []

    def assign(self, slot, payload):
        p = self.profile
        assert mac.natural(slot) and slot <= self.slots and slot < p.limit and self.rows < p.limit
        value = (self.rows, payload, p.leaf(slot, self.rows, payload))
        if slot == self.slots:
            self.values.append(value)
            self.slots += 1
        else:
            self.values[slot] = value
        self.rows += 1

    def path(self, slot):
        assert mac.natural(slot) and slot < self.slots
        ordinal, _, digest = self.values[slot]
        return Value(slot, ordinal, digest), None

    def open(self, slot):
        assert mac.natural(slot) and slot < self.slots
        ordinal, payload, _ = self.values[slot]
        return PlainOpening(slot, ordinal, payload)


class Producer(base.Producer):
    def make_helper(self, suite):
        return CurrentValues(suite.shards)

    def detach(self):
        self.archive = self.index.detach()
        self.copies.detach()
        self.index = self.helper = self.current = self.locator = self.bindings = None
        self.keys.root = None
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


def bind(packet, provider):
    """Honest per-role transport attaches previously issued current receipts."""
    assert type(packet) is refreshed.Step and type(packet.source) is source.Step
    assert type(packet.refresh) is Value and packet.source.helper is None
    value = packet.refresh
    receipt = provider.receipts[value.slot]
    assert (receipt.slot, receipt.ordinal, receipt.digest) == (value.slot, value.ordinal, value.old)
    old = packet.source.old
    if old is not None:
        assert type(old) is PlainOpening
        old = provider.opening(old.slot, old.payload)
        assert old.receipt.ordinal == packet.source.old.ordinal
    return refreshed.Step(source.Step(old, None, packet.source.update), receipt)


class Auditor(base.Auditor):
    def __init__(self, suite, mapper, identity, key=None):
        self.identity, self.mac_key = identity, key
        self.receipt = None
        super().__init__(suite, mapper)
        # Only the helper retains the key after initialization.
        del self.mac_key

    def make_helper(self, suite):
        return mac.Auditor(suite.shards, self.identity, self.mac_key)

    def initialize_helper(self, payload):
        plan = self.helper.prepare(0, payload)
        self.helper.commit(plan)
        return plan

    def finish_helper(self, plan):
        # The parent calls this after index, RowLog, copy rounds and raw/event
        # phase advancement, and never calls it on a failed precommit path.
        self.receipt = self.helper.release(plan)

    def helper_restored(self, plan, error):
        self.helper.restored(plan, error)

    def refresh_digest(self, receipt):
        target = copies.scheduled_slot(self.suite.copies, self.copies.pin)
        assert type(receipt) is mac.Receipt and type(receipt.slot) is int and receipt.slot == target
        digest = self.helper.authenticate(receipt)
        assert digest is not None
        self.refresh_work['authenticated_digest_refreshes'] += 1
        self.refresh_work['refresh_digest_bytes'] += len(digest)
        return digest

    def old_row(self, opening):
        assert type(opening) is mac.Opening
        payload = self.helper.read(opening)
        assert type(payload) is bytes
        row = json.loads(payload)
        assert type(row) is dict and raw.canonical(row) == payload
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count', 'head', 'last', 'value', 'event'}
        assert row['slot'] == opening.slot and row['context'] == self.suite.source_ctx
        return row

    def checkpoint(self):
        assert self.helper.pending is None
        return super().checkpoint()


Suite, Reader = base.Suite, base.Reader
