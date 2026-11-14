"""One-pass complete semantics, including valid-root malicious transcripts."""

from dataclasses import replace
import json
from unittest.mock import patch

from . import check_sorted_semantic_rows as fixtures
from . import semantic_batches, sorted_semantic_rows
from . import streamed_semantic_rows as streamed
from .check_streamed_primitives import OnePass, rejected
from .counted_history import chain, empty_head


SECTIONS = ('old_net', 'old_rows', 'rows', 'updates', 'controls')


def checked(old, new, records, packet):
    streams = {name: OnePass(getattr(packet, name)) for name in SECTIONS}
    supplied = streamed.Packet(packet.slots, streams['old_net'], streams['old_rows'],
                               packet.raw_frontier, packet.row_frontier, streams['rows'],
                               streams['updates'], streams['controls'])
    raw = OnePass(records)

    def forbidden(*args, **kwargs):
        raise AssertionError('stream verifier called a whole materialized verifier')

    with patch.object(sorted_semantic_rows, 'verify', forbidden), \
         patch.object(sorted_semantic_rows, 'verify_batch', forbidden), \
         patch.object(semantic_batches, 'verify_batch', forbidden):
        result = streamed.verify(old, new, raw, supplied)
    assert raw.read == len(records)
    assert all(streams[name].read == len(getattr(packet, name)) for name in SECTIONS)
    return result


def malformed(old, new, records, packet, counts):
    for name in SECTIONS:
        values = getattr(packet, name)
        if values:
            counts['framing_rejections'] += rejected(lambda: checked(
                old, new, records, replace(packet, **{name: values[:-1]})))
        extra = values[:1] or (None,)
        counts['framing_rejections'] += rejected(lambda: checked(
            old, new, records, replace(packet, **{name: values + extra})))
    if records:
        counts['framing_rejections'] += rejected(lambda: checked(old, new, records[:-1], packet))
    counts['framing_rejections'] += rejected(lambda: checked(old, new, records + (b'',), packet))


def genuine_roots(old, new, records, packet, counts):
    def changed_row(index, row, reason):
        rows = packet.rows[:index] + (row,) + packet.rows[index + 1:]
        changed = sorted_semantic_rows.reconfigure(old, records, replace(packet, rows=rows))
        forged = fixtures.reroot(old, new, changed)
        fixtures.weak_roots(old, forged, records, changed)
        fixtures.reject(lambda: checked(old, forged, records, changed), reason)
        counts['genuine_root_rejections'] += 1

    for index, row in enumerate(packet.rows):
        if row.kind == 'event' and row.count >= 2:
            stale = empty_head(old.context, row.key)
            changed_row(index, replace(row, previous=stale,
                head=chain(old.context, row.key, row.count, stale,
                           row.position, row.raw, row.value)), 'current Event state')
            break
    for index, row in enumerate(packet.rows):
        if row.kind == 'repair':
            changed_row(index, replace(row, count=row.count + 1), 'repair preserved fields')
            fresh = packet.rows[index - 1]
            changed_row(index - 1, replace(fresh, successor=fresh.key), 'current insertion gap')
            break
    missing = sorted_semantic_rows.reconfigure(old, records,
        replace(packet, slots=(), old_net=(), old_rows=()))
    fixtures.weak_roots(old, new, records, missing)
    fixtures.reject(lambda: checked(old, new, records, missing), 'uninitialized slot')
    counts['genuine_root_rejections'] += 1


def main():
    counts = dict(batches=0, rows=0, switches=0, framing_rejections=0,
                  genuine_root_rejections=0, initial_repair_rows=0)
    before = tuple(str(i).encode() + b'|old' for i in range(35))
    wide = b','.join(str(i).encode() for i in range(75)) + b'|all'
    cases = (((), ()), ((), (b'',)), ((b'a|old',), ()),
             ((b'a,b|old',), (b'a,a,c|both', b'|zero', b'a|repeat')),
             (before, (wide, b'|zero', wide, b'a|fresh', b'a|repeat')))
    for budget in (16, 64, 256):
        for prior, records in cases:
            old, new, records, packet, expected = fixtures.fixture(prior, records, budget)
            reference, old_work = sorted_semantic_rows.verify(old, new, records, packet)
            rows, work = checked(old, new, records, packet)
            assert rows == reference == expected
            assert all(work[name] == value for name, value in old_work.items())
            counts['batches'] += 1
            counts['rows'] += len(rows)
            counts['switches'] += work['switches']
            malformed(old, new, records, packet, counts)
            if records:
                initial, _ = sorted_semantic_rows.initial_rows(old, packet)
                counts['initial_repair_rows'] += sum(x.row.kind == 'repair' for x in initial)
                genuine_roots(old, new, records, packet, counts)
                assert work['updates'] == len(rows)
                assert work['update_positions'] == work['updates'] + work['forwards']
                assert work['net_query_visits'] <= len(packet.slots) * old.net.capacity.bit_length()
    # The helper constructs all three locally valid net updates and actual
    # append roots. Only its final complete-relation call is replaced here.
    with patch.object(fixtures, 'checked', checked):
        counts['duplicate_key_valid_local_updates'] = fixtures.duplicate_old_key()
    counts['genuine_root_rejections'] += 1
    for raw in (b'a,b|all', b'|zero'):
        old, new, records, packet, _ = fixtures.fixture((b'a,b|old',), (raw,), 64)
        changed = replace(packet, rows=packet.rows[:-1], updates=packet.updates[:-1])
        forged = fixtures.reroot(old, new, changed)
        fixtures.weak_roots(old, forged, records, changed)
        fixtures.reject(lambda: checked(old, forged, records, changed), 'missing semantic row')
        counts['genuine_root_rejections'] += 1
    assert counts['initial_repair_rows'] > 0
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
