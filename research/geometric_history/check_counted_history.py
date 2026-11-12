"""Independent full-history relation checks, not the hybrid complexity claim.

The certificate oracle represents already issued, correctly replayed statements.
Snapshots and private search arrays are rebuilt/scanned in this diagnostic.
No PQ signer, packed-net implementation or logarithmic updater is supplied.
"""

from collections import Counter
from dataclasses import replace
from itertools import product
import json

from . import counted_history as ch


def rejects(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('invalid transcript accepted')


def check_bridges(counts):
    context = 'independent-prefix-check'
    empty = ch.empty_root(context, 'raw')
    rejects(lambda: ch.verify_prefix(context, 'raw', 0, empty, 0, '1' * 64, ('1' * 64,)))
    counts['noncanonical_empty_root_rejections'] += 1
    for size in range(65):
        values = ['record-' + str(i) for i in range(size)]
        tree = ch.build_tree(context, 'raw', values)
        for old in range(size + 1):
            original = ch.build_tree(context, 'raw', values[:old])
            proof = ch.prefix_bridge(tree, old)
            ch.verify_prefix(context, 'raw', old, original.root, size, tree.root, proof)
            assert len(proof) <= 2 * max(1, size.bit_length()) + 1
            counts['two_root_prefix_bridges'] += 1
            rejects(lambda: ch.verify_prefix(context, 'raw', old, original.root,
                                               size, tree.root, proof + ('0' * 64,)))
            rejects(lambda: ch.verify_prefix(context, 'raw', old, '0' * 64,
                                               size, tree.root, proof))
            counts['prefix_root_and_framing_rejections'] += 2
        if size:
            altered = ch.build_tree(context, 'raw', ['changed'] + values[1:])
            proof = ch.prefix_bridge(tree, min(size, 3))
            rejects(lambda: ch.verify_prefix(context, 'raw', min(size, 3),
                                               ch.build_tree(context, 'raw', values[:min(size, 3)]).root,
                                               size, altered.root, proof))
            counts['genuine_fork_root_rejections'] += 1


def oracle(records, label, count, start=0, stop=None):
    stop = count if stop is None else stop
    # Direct raw-byte scan, independent of row ordinals, counters and proofs.
    result = []
    for raw, record in enumerate(records[:count]):
        prefix = record.split(b'|', 1)[0]
        labels = set(prefix.split(b',')) if prefix else set()
        if start <= raw < stop and label in labels:
            result.append((raw, record))
    return result


def check_histories(counts):
    height = 5
    source = ch.ReferenceSource('general-raw-history', height)
    original = [source.publish().checkpoint]
    records = [b'|zero', b'a,a|first', b'b|second', b'a,c|third', b'|\x00\xff',
               b','.join(b'new-' + str(i).encode() for i in range(24)) + b'|large-fanout',
               b'a|next', b'b,c|next', b'z|born-late', b'|', b'a,z,a|deduplicated',
               b'\x00\xff|binary-label', b'a|last', b'|last-zero']
    crossed_inside_record = False
    for i, record in enumerate(records):
        before = len(source.rows)
        source.append(record)
        crossed_inside_record |= before < source.threshold < len(source.rows)
        if i in (2, 6):
            # Failed attempts must not replace an accepted geometric anchor.
            anchors = dict(source.anchors.anchors)
            source.publish(accepted=False)
            assert source.anchors.anchors == anchors
            counts['failed_publications_preserve_anchor'] += 1
        if i not in (2, 6, 9):
            cp = source.publish().checkpoint
            assert source.publish().checkpoint == cp
            original.append(cp)
    assert crossed_inside_record and source.early_ticks == source.threshold - 1
    assert {cp.mode for cp in original} == {'early', 'late'}
    counts['large_fanout_assignment_threshold_crossings'] += 1
    source.stopped = True
    source.current = None
    issued = {cp.pin() for cp in original}
    # Drop replaced late data bodies; only checkpoint BYTES remain in those slots.
    retained = set(source.anchors.anchors.values())
    for cut, snapshot in list(source.accepted.items()):
        if snapshot.checkpoint.mode == 'late' and cut not in retained:
            source.accepted[cut] = replace(snapshot, index=None, rows=None, raw=None)
            counts['replaced_late_snapshot_bodies_dropped'] += 1
    calls = 0

    def certificate(cp):
        nonlocal calls
        calls += 1
        return cp.pin() in issued

    builder = ch.build_map

    def forbidden(*args, **kwargs):
        raise AssertionError('query tried to rebuild an index')

    ch.build_map = forbidden
    try:
        for old in original:
            for label in (b'a', b'b', b'c', b'z', b'new-0', b'\x00\xff', b'absent'):
                key = ch.key_for(label)
                expected = oracle(records, label, old.raw_count)
                packet = ch.prove_latest(source, old, key)
                before_calls = calls
                answer = ch.verify_latest(old, old.pin(), key, height, packet, certificate)
                assert (None if answer is None else answer.raw) == (expected[-1][0] if expected else None)
                if old.mode == 'early':
                    assert calls == before_calls and packet.anchor == old
                    counts['early_no_extra_certificate_queries'] += 1
                else:
                    assert calls - before_calls == int(packet.anchor != old)
                    assert old.cut <= packet.anchor.cut < 2 * old.cut
                    assert old.cut.bit_length() - 1 >= height
                    counts['late_bounded_age_queries'] += 1
                counts['old_latest_or_absence_queries'] += 1
                for start in range(old.raw_count + 1):
                    for stop in range(start, old.raw_count + 1):
                        proof = ch.prove_range(source, old, key, start, stop)
                        answer = ch.verify_range(old, old.pin(), key, height,
                                                 start, stop, proof, certificate)
                        actual = [(item.raw, item.payload) for item in answer]
                        assert actual == oracle(records, label, old.raw_count, start, stop)
                        counts['complete_raw_interval_queries'] += 1
                        counts['empty_interval_answers'] += not answer
                        if answer:
                            bad = replace(proof, records=proof.records[:-1])
                            rejects(lambda: ch.verify_range(old, old.pin(), key, height,
                                                              start, stop, bad, certificate))
                            first = replace(proof.records[0], payload=proof.records[0].payload + b'!')
                            bad = replace(proof, records=(first,) + proof.records[1:])
                            rejects(lambda: ch.verify_range(old, old.pin(), key, height,
                                                              start, stop, bad, certificate))
                            counts['range_omission_and_payload_rejections'] += 2
                rejects(lambda: ch.verify_latest(old, '0' * 64, key, height, packet, certificate))
                bad = replace(packet, row_bridge=packet.row_bridge + ('0' * 64,))
                rejects(lambda: ch.verify_latest(old, old.pin(), key, height, bad, certificate))
                bad = replace(packet, anchor=replace(packet.anchor, context='wrong-context'))
                rejects(lambda: ch.verify_latest(old, old.pin(), key, height, bad, certificate))
                if packet.anchor != old:
                    rejects(lambda: ch.verify_latest(old, old.pin(), key, height, packet, lambda cp: False))
                    counts['missing_anchor_certificate_rejections'] += 1
                counts['pin_bridge_context_rejections'] += 3
    finally:
        ch.build_map = builder
    counts['certificate_oracle_calls'] = calls
    return {'rows_including_markers_and_repairs': len(source.rows), 'raw_records': len(records),
            'published_cuts': [cp.cut for cp in original], 'threshold': source.threshold,
            'early_assignment_ticks': source.early_ticks, 'retained_late_cuts': sorted(retained)}


def check_genuine_row_substitution(counts):
    source = ch.ReferenceSource('counted-row-negative-controls', 3)
    source.append(b'a|one'); source.append(b'a|two'); source.append(b'|padding')
    old = source.publish().checkpoint
    key = ch.key_for(b'a')
    # A new larger key forces a genuine successor-repair row for a.
    label = next(('after-' + str(i)).encode() for i in range(1000)
                 if ch.key_for(('after-' + str(i)).encode()) > key)
    source.append(label + b'|new-key')
    source.append(b'a|three')
    anchor = source.publish().checkpoint
    assert old.cut <= anchor.cut < 2 * old.cut and old.cut.bit_length() == anchor.cut.bit_length()
    source.stopped = True
    packet = ch.prove_latest(source, old, key)
    snapshot = source.select(old)
    choices = [None] + [ch.open_leaf(snapshot.rows, row.position)
                        for row in source.rows if row.key == key]
    legitimate_repairs = [opening for opening in choices if opening and opening.value.kind == 'repair'
                          and opening.value.position >= old.cut]
    assert legitimate_repairs
    first = ch.open_leaf(snapshot.rows, source.postings[key][0].position)
    for repair in legitimate_repairs:
        # Its Merkle opening is valid; the history verifier must reject its TYPE.
        assert ch.verify_leaf(source.context, 'row', anchor.row_root, anchor.cut, repair) == repair.value
        forged = replace(packet, before=first, after=repair)
        rejects(lambda: ch.verify_latest(old, old.pin(), key, 3, forged, lambda cp: cp == anchor))
        counts['genuine_repair_as_successor_rejections'] += 1
    for before, after in product(choices, repeat=2):
        forged = replace(packet, before=before, after=after)
        try:
            result = ch.verify_latest(old, old.pin(), key, 3, forged, lambda cp: cp == anchor)
        except ValueError:
            counts['substituted_boundary_pairs_rejected'] += 1
        else:
            assert result == source.postings[key][1]
            counts['substituted_boundary_pairs_correct'] += 1


def main():
    counts = Counter()
    check_bridges(counts)
    fixture = check_histories(counts)
    check_genuine_row_substitution(counts)
    print(json.dumps(dict(counts=counts, fixture=fixture,
                         snapshot_builder_is_logarithmic=False,
                         early_backend_is_packed_net=False,
                         actual_hash_and_counted_chain_relations=True,
                         certificate_security_and_own_raw_replay_are_premises=True,
                         all_queries_after_input_stops=True,
                         performance_experiments=0, secure_pq_signature=False), indent=2))


if __name__ == '__main__':
    main()
