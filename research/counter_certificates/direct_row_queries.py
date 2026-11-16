"""Original-cut queries under already certified complete-row commitments.

Conventional value authentication, not a new commitment or source proof.
The existing source checkpoint, update protocol and historical range format
are unchanged. No global RowLog/raw inclusion path is needed by this API.
"""

from dataclasses import dataclass
import json

import cached_raw_audit as source
import cached_selector_radix as radix
import check_selective_raw as raw
from check_known_gap_history import History


@dataclass(frozen=True)
class KeyProof:
    slot: int
    ordinal: int
    payload: bytes
    path: radix.Read


@dataclass(frozen=True)
class LatestProof:
    key: KeyProof
    record: object


def prove_key(producer, cp, key):
    producer.original(cp)
    assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
    slot, pred, _ = History(producer.keys.roots).find(cp.events, key)
    slot = slot if slot is not None else (0 if pred is None else pred)
    path = producer.archive.prove(cp.index, slot)
    leaf = radix.verify_read(producer.suite.radix, cp.index, slot, path)
    ordinal = producer.binding_ordinals[leaf]
    return KeyProof(slot, ordinal, producer.rows.items[ordinal], path)


def prove_latest(producer, cp, key):
    proof = prove_key(producer, cp, key)
    row = json.loads(proof.payload)
    record = producer.record(row) if row['key'] == key else None
    return LatestProof(proof, record)


class Reader(source.Reader):
    def authenticated_row(self, cp, proof):
        assert type(proof) is KeyProof
        assert type(proof.slot) is int and 0 <= proof.slot < cp.slots
        assert type(proof.ordinal) is int and 0 <= proof.ordinal < cp.rows
        leaf = radix.verify_read(self.suite.radix, cp.index, proof.slot, proof.path)
        assert leaf is not None and source.binding(self.suite, proof.ordinal, proof.payload) == leaf
        row = json.loads(proof.payload)
        assert type(row) is dict and raw.canonical(row) == proof.payload
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count',
                            'head', 'last', 'value', 'event'}
        assert row['context'] == self.suite.source_ctx and row['slot'] == proof.slot
        # The certified source relation establishes the complete row invariant.
        # These checks frame the public answer; they do not replay its history.
        assert row['kind'] in ('genesis', 'event', 'repair')
        assert type(row['slot']) is int and type(row['count']) is int
        raw.hash_bytes(row['head'])
        key, successor = row['key'], row['next']
        assert successor is None or type(successor) is int and 0 <= successor < 1 << 256
        if key is None:
            assert proof.slot == 0 and row['count'] == 0 and row['event'] is None
            assert row['kind'] != 'event' and row['last'] == -1 and row['value'] is None
            assert row['head'] == raw.empty_head(self.suite.source_ctx, None)
        else:
            assert type(key) is int and 0 <= key < 1 << 256 and proof.slot > 0
            assert successor is None or key < successor
            assert 1 <= row['count'] <= cp.raw_count and row['kind'] != 'genesis'
            event = row['event']
            assert type(event) is dict and set(event) == {
                'position', 'raw_position', 'label_ordinal', 'tag', 'raw_hash'}
            assert all(type(event[k]) is int for k in
                       ('position', 'raw_position', 'label_ordinal', 'tag'))
            assert type(row['last']) is int and 0 <= event['position'] == row['last'] < cp.events
            assert 0 <= event['raw_position'] < cp.raw_count and 0 <= event['label_ordinal'] < cp.events
            assert event['tag'] == int(key != raw.MARKER)
            assert row['value'] == raw.event_value(self.suite.source_ctx, key, event, self.suite.w)
        return row

    def current_key(self, cp, key, proof):
        self.checkpoint(cp)
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        row = self.authenticated_row(cp, proof)
        if row['key'] == key:
            return row
        assert row['key'] is None or row['key'] < key
        assert row['next'] is None or key < row['next']
        return self.zero(key)

    @raw.reject_errors
    def head(self, cp, key, proof):
        return self.current_key(cp, key, proof)

    @raw.reject_errors
    def latest(self, cp, key, proof):
        assert type(proof) is LatestProof
        row = self.current_key(cp, key, proof.key)
        if not row['count']:
            assert proof.record is None
            return False, None
        event, value = self.record(cp, key, proof.record)
        assert event == row['event'] and value == row['value']
        return True, proof.record
