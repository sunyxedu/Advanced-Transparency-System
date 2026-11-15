#!/usr/bin/env python3
"""Check direct immutable short probes; no timings or security parameters.

Probes must read exactly four fixed-width words and must not invoke the
whole-chunk decoder, digest-keyed object lookup or hashing. Original proof
comparison and actual coordinate relocation are separate correctness checks.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import check_selective_packed_buffer as packed
import check_selective_retention as retained


def forbidden(*args, **kwargs):
    raise AssertionError('full decoder, hash lookup or hash used by short probe')


def probe_only(store, coordinates, counts):
    take = retained.Reader.take
    reads = []

    def measured_take(reader, size):
        assert size == store.p.word_bytes
        reads.append(size)
        return take(reader, size)

    with patch.object(retained, 'entry', forbidden), \
         patch.object(store, 'get', forbidden), \
         patch.object(store.p, 'hash', forbidden), \
         patch.object(retained.Reader, 'take', measured_take):
        for key, fields in coordinates:
            for offset, expected in enumerate(fields):
                before = len(reads)
                if expected.key is None:
                    try:
                        store.short_field_at(key, offset)
                    except AssertionError:
                        counts['tombstone_rejections'] += 1
                    else:
                        raise AssertionError('inactive field used as a key')
                else:
                    assert store.short_field_at(key, offset) == expected
                    counts['four_word_probes'] += 1
                assert len(reads)-before == 4
            for offset in (-1, len(fields)):
                before = len(reads)
                try:
                    store.short_field_at(key, offset)
                except AssertionError:
                    counts['offset_rejections'] += 1
                else:
                    raise AssertionError('invalid field offset accepted')
                assert len(reads) == before
    counts['payload_word_reads'] += len(reads)


def coordinate_fixture(t):
    p, counts = packed.Profile(2, t), Counter()
    store, coordinates = retained.Store(p), []
    for page in (1, 2):
        fields = tuple(packed.Field(i, None, None) if i % 7 == 6 else
                       packed.Field(i, page*100+i, page*1000+i) for i in range(t))
        for length in sorted({1, max(1, t//2), t}):
            chunk = packed.Chunk(1, page, 0, fields[:length])
            body = chunk.encode(p)
            store.add(b'entry', body, p.hash(b'entry', body))
            coordinates.append((retained.coordinate(chunk), chunk.fields))
        if page == 1:
            store.freeze()
    assert store.audit_coordinate_objects() == len(coordinates)
    probe_only(store, coordinates, counts)
    old_locations = dict(store.young_entries)
    frozen_locations = dict(store.frozen_entries)
    store.collect(list(store.young), forced=True)
    assert store.audit_coordinate_objects() == len(coordinates)
    for key, old in old_locations.items():
        new = store.young_entries[key]
        assert new.obj is not old.obj and new.obj == old.obj
        assert new.hashed == old.hashed
        counts['relocated_coordinate_checks'] += 1
    assert store.frozen_entries == frozen_locations
    for key, old in frozen_locations.items():
        assert store.frozen_entries[key].obj is old.obj
        counts['frozen_identity_checks'] += 1
    detached = store.detached()
    # Removing the source's dictionaries must not remove detached ownership.
    store.young.clear()
    store.frozen.clear()
    store.young_entries.clear()
    store.frozen_entries.clear()
    assert detached.audit_coordinate_objects() == len(coordinates)
    probe_only(detached, coordinates, counts)
    for key, fields in coordinates:
        _, chunk = detached.entry_at(key)
        assert chunk.fields == fields
        counts['final_full_chunk_checks'] += 1
    return dict(packing=t, word_bytes=p.word_bytes, digest_bytes=p.digest_bytes,
                coordinates=len(coordinates), counts=dict(counts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    coordinates = [coordinate_fixture(t) for t in (1, 2, 4, 16, 64)]
    # Full original-root proof equality exercises an independently larger
    # packing/fanout ratio than the existing tree and retention fixtures.
    historical = [retained.fixture(2, 8, 950, count=160)]
    counts = Counter()
    for case in coordinates+historical:
        counts.update(case['counts'])
    dependencies = {}
    for path in (Path(__file__), Path(retained.__file__), Path(packed.__file__),
                 Path(retained.radix.__file__)):
        dependencies[str(path.resolve().relative_to(Path.cwd()))] = hashlib.sha256(path.read_bytes()).hexdigest()
    result = dict(coordinate_fixtures=coordinates, historical_fixtures=historical,
                  counts=dict(counts), dependencies=dependencies,
                  private_dictionary_runtime_is_a_premise=True,
                  claims_timing=False, claims_concrete_security=False,
                  claims_complete_sota=False)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(counts=counts)))


if __name__ == '__main__':
    main()
