"""Archive-only one-pass witnesses for arbitrary published old intervals."""

from contextlib import ExitStack
from copy import copy
from dataclasses import replace
import json
from unittest.mock import patch
import weakref

from . import compose_batches, semantic_batches, sorted_semantic_rows
from . import streamed_semantic_rows, streamed_witness_archive as source
from .check_streamed_primitives import OnePass, rejected
from .compose_batches import Transition
from .counted_history import key_for
from .semantic_batches import Producer
from .shared_witness_archive import CompleteChronicle, WitnessArchive


class IndexedOnly:
    """Borrow a retained archive sequence; forbid slices and whole scans."""
    def __init__(self, values, changed=None):
        self.values, self.changed = values, changed or {}

    def __len__(self):
        return len(self.values)

    def __getitem__(self, index):
        assert type(index) is int and index >= 0, 'archive slice or invalid index'
        return self.changed[index] if index in self.changed else self.values[index]

    def __iter__(self):
        raise AssertionError('whole archive sequence iteration')


def guarded(archive):
    out = copy(archive)
    out.raw, out.rows = copy(archive.raw), copy(archive.rows)
    out.raw.values, out.rows.values = IndexedOnly(archive.raw.values), IndexedOnly(archive.rows.values)
    out.parents, out.updates = IndexedOnly(archive.parents), IndexedOnly(archive.updates)
    out.boundaries = IndexedOnly(archive.boundaries)
    return out


def make(blocks, budget):
    producer = Producer(width=16, budget=budget)
    producer_ref = weakref.ref(producer)
    archive, packets = WitnessArchive(producer.checkpoint), []
    for records in blocks:
        records = tuple(records)
        old, new, packet = producer.batch(records)
        packets.append(weakref.ref(packet))
        archive.ingest(Transition(old, new, records, packet))
    expected = tuple(producer.source.rows)
    del producer, packet
    assert producer_ref() is None and all(p() is None for p in packets)
    return archive, expected


def checked(archive, first, last):
    def forbidden(*args, **kwargs):
        raise AssertionError('stream source fell back to a materialized witness/verifier')

    with ExitStack() as stack:
        for module, name in ((WitnessArchive, 'interval'), (CompleteChronicle, 'opening'),
                             (compose_batches, 'net_open_catalogue'),
                             (semantic_batches, 'verify_batch'), (sorted_semantic_rows, 'verify'),
                             (sorted_semantic_rows, 'verify_batch')):
            stack.enter_context(patch.object(module, name, forbidden))
        streams = source.prepare(archive, first, last)
        work = streams.work
        assert work['raw_records'] == work['rows'] == work['updates'] == work['control_bits'] == 0
        nonempty = streams.new.raw_count > streams.old.raw_count
        assert work['net_generation_passes'] == int(nonempty)
        sections = {name: OnePass(getattr(streams.packet, name))
                    for name in ('old_net', 'old_rows', 'rows', 'updates', 'controls')}
        packet = replace(streams.packet, **sections)
        raw = OnePass(streams.records)
        rows, verified = streamed_semantic_rows.verify(streams.old, streams.new, raw, packet)
        assert work['raw_records'] == raw.read == streams.new.raw_count - streams.old.raw_count
        assert work['rows'] == work['updates'] == len(rows)
        assert work['control_bits'] == verified['switches'] == sections['controls'].read
        assert work['net_generation_passes'] == 2 * int(nonempty)
        if nonempty:
            prep = work['preparation_verifier']
            assert work['net_disclosures'] == 2 * prep['positions'] == 2 * sections['old_net'].read
            assert work['net_body_hashes'] == 2 * prep['hashes']
            assert work['net_query_visits'] <= 2 * len(packet.slots) * streams.old.net.capacity.bit_length()
            assert work['metadata_rows'] == 2 * len(rows) + len(packet.slots)
            assert work['initial_metadata_rows'] == work['chronicle_atoms'] == len(packet.slots)
        return streams.old, streams.new, rows, verified, work


def exercise(blocks, budget, counts):
    archive, expected = make(blocks, budget)
    borrowed = guarded(archive)
    counts['detached_archives'] += 1
    for last in range(len(archive.boundaries)):
        for first in range(last + 1):
            # Independent reference construction and verification happen before
            # the guarded source. They are test scaffolding, never its input.
            reference, _ = archive.interval(first, last)
            packet = sorted_semantic_rows.convert(reference)
            reference_rows, reference_work = sorted_semantic_rows.verify(
                reference.old, reference.new, reference.records, packet)
            byte_count = sum(map(len, reference.records))
            old, new = reference.old, reference.new
            del reference, packet
            one = checked(borrowed, first, last)
            two = checked(borrowed, first, last)
            assert one == two  # Both runs independently regenerate every stream.
            actual_old, actual_new, rows, work, generated = one
            assert (actual_old, actual_new) == (old, new)
            assert rows == reference_rows == expected[old.net.cut:new.net.cut]
            assert all(work[name] == value for name, value in reference_work.items())
            assert generated['decoded_bytes'] == byte_count
            assert generated['ancestor_steps'] == new.net.slots - old.net.slots <= len(rows)
            counts['intervals'] += 1
            counts['source_resets'] += 2
            counts['rows'] += len(rows)
            counts['source_net_disclosures'] += 2 * generated['net_disclosures']
            counts['chronicle_fringe_hashes'] += 2 * generated['chronicle_fringe_hashes']
    for first, last in ((-1, 0), (2, 1), (0, len(archive.boundaries)), (False, 1)):
        counts['invalid_source_rejections'] += rejected(lambda: source.prepare(borrowed, first, last))
    missing = guarded(archive)
    missing.net_bodies = dict(archive.net_bodies)
    del missing.net_bodies[archive.boundaries[0].net.root]
    counts['invalid_source_rejections'] += rejected(lambda: checked(missing, 0, len(archive.boundaries) - 1))
    changed = guarded(archive)
    changed.raw.values = IndexedOnly(archive.raw.values, {0: archive.raw.values[0] + '00'})
    counts['invalid_source_rejections'] += rejected(lambda: checked(changed, 0, len(archive.boundaries) - 1))


def main():
    counts = dict(detached_archives=0, intervals=0, source_resets=0, rows=0,
                  source_net_disclosures=0, chronicle_fringe_hashes=0,
                  invalid_source_rejections=0, independent_chronicle_proofs=0)
    records = tuple(str(i).encode() + b',a|' + bytes([i]) for i in range(18))
    wide = b','.join(str(i).encode() for i in range(35)) + b'|wide'
    blocks = ((), (b'',), records[:5], (wide,), (), records[5:],
              (b'|zero', b'a,a|repeat', wide), ())
    for budget in (16, 64, 256):
        exercise(blocks, budget, counts)
    labels = sorted((str(i).encode() for i in range(48)), key=key_for)
    archive, expected = make((tuple(x + b'|old' for x in labels[:3]),
                              tuple(x + b'|new' for x in labels[3:])), 64)
    old, new, rows, _, work = checked(guarded(archive), 1, 2)
    assert rows == expected[old.net.cut:new.net.cut] and work['ancestor_steps'] == 45
    assert sum(archive.parents[s] == s - 1 for s in range(2, len(archive.parents))) == 48
    changed = guarded(archive)
    changed.parents = IndexedOnly(archive.parents, {old.net.slots: 1})
    counts['invalid_source_rejections'] += rejected(lambda: checked(changed, 1, 2))
    counts['chain_ancestor_steps'] = work['ancestor_steps']
    tree = CompleteChronicle('streamed-archive-fringe', 'row')
    for i in range(65):
        tree.append(('value', i))
    for count in range(1, 66):
        for indices in ((), (0,), (count - 1,), tuple(range(0, count, 3))):
            stats = {}
            assert tuple(source.chronicle_open(tree, count, indices, stats)) == tree.opening(count, indices)
            counts['independent_chronicle_proofs'] += 1
            counts['chronicle_fringe_hashes'] += stats.get('chronicle_fringe_hashes', 0)
    assert counts['intervals'] >= 100 and counts['chronicle_fringe_hashes'] > 0
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
