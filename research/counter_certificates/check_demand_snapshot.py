#!/usr/bin/env python3
"""Exact old-source static-index adapter checks; no performance experiment."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

import check_selective_raw as raw
import demand_snapshot as static


def rejected(call, counts, name):
    try:
        call()
    except (AssertionError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        counts[name] += 1
        return
    raise AssertionError('accepted '+name)


def replay(suite, records, seed):
    result = static.OwnReplay(suite, raw.decode_labels, seed)
    for record in records:
        result.append(record)
    return result


def fixture(b, packing, counts):
    suite = raw.example_suite(b, packing, threshold=16)
    producer = raw.Producer(suite, raw.decode_labels)
    original_replays = [raw.Replay(suite, raw.decode_labels) for _ in range(3)]
    originals = raw.Certification(suite)
    checkpoints = [raw.publish(producer, original_replays, originals, counts)]
    labels = [b'key:'+str(i).encode() for i in range(12)]
    special = [b'', b'null\0key', b'long-label/'+bytes(range(256))*4]
    records = []
    for i in range(18):
        selected = [] if i % 5 == 0 else [labels[i % 12], labels[(3*i+1) % 12]]
        if i == 3:
            selected = labels+special+[special[-1], b'']
        if i == 9:
            selected = [b'future:'+str(j).encode() for j in range(20)]
        if i == 15:
            selected = [b'late/only']
        record = raw.encode_record(selected, bytes([i, 0, 255])*i)
        records.append(record)
        producer.append(record)
        for original in original_replays:
            original.append(record)
        checkpoints.append(raw.publish(producer, original_replays, originals, counts))
    # Materialization happens only AFTER the current producer state is gone.
    producer.detach()
    assert producer.index is producer.current is producer.locator is None
    certs, vectors, own = static.Certification(suite, originals), {}, {}
    cuts = (0, 1, 2, 4, 7, 10, 14, 17, 18)
    def materialize(cut):
        cp = checkpoints[cut]
        local = replay(suite, records[:cut], 19)
        independent = [replay(suite, records[:cut], seed) for seed in (31, 47, 83)]
        vector = local.finish(cp)
        before = len(certs.accepted)
        certs.attest(cp, vector.descriptor, independent)
        assert len(certs.accepted) == before+1
        assert all(local.replay.index.last == r.replay.index.last for r in independent)
        latest = {}
        for ordinal, payload in enumerate(producer.rows.items[:cp.rows]):
            latest[json.loads(payload)['slot']] = ordinal
        assert set(latest) == set(range(cp.slots))
        for slot, ordinal in latest.items():
            assert static.verify(suite, certs, cp, slot, vector.open(slot)) == ordinal
            counts['independent_slot_agreements'] += 1
        vector.detach()
        vectors[cp.identity(suite.p)] = vector
        own[cut] = independent
        counts['own_raw_materializations'] += 4
        counts['replayed_raw_records'] += 4*cut
        counts['replayed_assignments'] += 4*cp.rows
        counts['static_retained_slots'] += cp.slots
        counts['static_retained_hashes'] += len(vector.store.manager.archive)
        counts['static_extra_certificates'] += 1

    for cut in cuts:
        materialize(cut)

    view = static.View(producer, vectors)
    assert not any(hasattr(view, name) for name in ('index', 'archive', 'current', 'locator'))
    reader = static.Reader(suite, originals, certs)
    keys = [raw.key_for(suite.config['mapper_id'], label)
            for label in labels+special+[b'future:3', b'late/only', b'never-added']]
    for cut in cuts:
        cp, oracle = checkpoints[cut], raw.expanded(records[:cut], suite)
        for key in keys:
            expected = oracle.get(key, [])
            proof = view.latest(cp, key)
            answer = reader.latest(cp, key, proof)
            assert answer == (bool(expected), expected[-1] if expected else None)
            counts['detached_latest_answers'] += 1
            counts['absence_answers'] += int(not expected)
            for lo, hi in ((0, cut), (cut//3, 2*cut//3), (0, 0), (cut, cut)):
                packet = view.range(cp, key, lo, hi)
                actual = reader.range(cp, key, lo, hi, packet)
                assert actual == [x for x in expected if lo <= x['raw_position'] < hi]
                counts['detached_range_answers'] += 1
                if actual:
                    bad = deepcopy(packet)
                    bad['records'].pop()
                    assert reader.range(cp, key, lo, hi, bad) is None
                    counts['omitted_history_rejections'] += 1

    # One already-published anchor per dyadic source-mass band. Tiny prefixes
    # keep their required exact source cuts. Queries remain separate and online.
    def band(cut):
        cp = checkpoints[cut]
        return ('tiny', cut) if cp.rows < suite.selective['freeze'] else ('band', cp.rows.bit_length()-1)

    groups = {}
    for cut in range(len(checkpoints)):
        groups[band(cut)] = cut
    anchor_cuts = sorted(set(groups.values()))
    for cut in anchor_cuts:
        if cut not in own:
            materialize(cut)
    anchor_for = {cp.identity(suite.p): checkpoints[groups[band(cut)]]
                  for cut, cp in enumerate(checkpoints)}
    shared_vectors = {checkpoints[cut].identity(suite.p): vectors[checkpoints[cut].identity(suite.p)]
                      for cut in anchor_cuts}
    shared = static.View(producer, shared_vectors, anchor_for)
    assert len(shared_vectors) < len(checkpoints)
    for cut, cp in enumerate(checkpoints):
        selected = shared.selected(cp)
        source_oracle = raw.expanded(records[:cut], suite)
        anchor_oracle = raw.expanded(records[:selected.raw_count], suite)
        for key in keys:
            expected = source_oracle.get(key, [])
            packet = shared.latest(cp, key)
            assert reader.latest(cp, key, packet) == (bool(expected), expected[-1] if expected else None)
            counts['shared_anchor_latest_answers'] += 1
            if not expected and key in anchor_oracle:
                counts['after_cut_insertions_excluded'] += 1
            for lo, hi in ((0, cut), (cut//2, cut), (0, 0), (cut, cut)):
                packet = shared.range(cp, key, lo, hi)
                assert reader.range(cp, key, lo, hi, packet) == [
                    x for x in expected if lo <= x['raw_position'] < hi]
                counts['shared_anchor_range_answers'] += 1
        counts['original_cuts_using_later_anchors'] += int(selected != cp)
    counts['shared_anchor_vectors'] += len(shared_vectors)
    # Fully valid later snapshots still need the original prefix bridge and
    # the verifier's age/small-prefix restriction.
    old = next(cp for cp in checkpoints if shared.selected(cp) != cp)
    packet = shared.latest(old, keys[0])
    assert packet['head']['extension']['raw']
    packet['head']['extension']['raw'][0] = b'\0'*32
    assert reader.latest(old, keys[0], packet) is None
    counts['bad_source_prefix_bridge_rejections'] += 1
    too_old = next(cp for cp in checkpoints
                   if suite.selective['freeze'] <= cp.rows and 2*cp.rows <= checkpoints[-1].rows)
    invalid = static.View(producer, vectors, {too_old.identity(suite.p): checkpoints[-1]})
    assert reader.latest(too_old, keys[0], invalid.latest(too_old, keys[0])) is None
    counts['too_recent_anchor_rejections'] += 1
    tiny = checkpoints[1]
    invalid = static.View(producer, vectors, {tiny.identity(suite.p): checkpoints[-1]})
    assert reader.latest(tiny, keys[0], invalid.latest(tiny, keys[0])) is None
    counts['tiny_prefix_anchor_rejections'] += 1

    cp, earlier = checkpoints[18], checkpoints[17]
    vector, past = (vectors[x.identity(suite.p)] for x in (cp, earlier))
    opening = vector.open(1)
    for name, altered in (
            ('stale_cut_rejections', past.open(1)),
            ('ordinal_rejections', replace(opening, ordinal=(opening.ordinal+1) % cp.rows)),
            ('boolean_ordinal_rejections', replace(opening, ordinal=True)),
            ('missing_sibling_rejections', replace(opening, siblings=opening.siblings[:-1])),
            ('extra_sibling_rejections', replace(opening, siblings=opening.siblings+(b'\0'*32,))),
            ('malformed_sibling_rejections', replace(opening, siblings=(b'bad',)+opening.siblings[1:])),
            ('cross_context_rejections', replace(opening, descriptor=replace(
                opening.descriptor, binding=replace(opening.descriptor.binding,
                    source_context=sha256(b'foreign').hexdigest())))),
            ('false_root_rejections', replace(opening, descriptor=replace(
                opening.descriptor, root=sha256(b'false-root').digest())))):
        rejected(lambda altered=altered: static.verify(suite, certs, cp, 1, altered), counts, name)
    for slot in (-1, True, cp.slots):
        rejected(lambda slot=slot: static.verify(suite, certs, cp, slot, opening), counts,
                 'slot_rejections')
    untrusted = static.Certification(suite, originals)
    rejected(lambda: static.verify(suite, untrusted, cp, 1, opening), counts,
             'uncertified_root_rejections')
    rejected(lambda: certs.attest(cp, vector.descriptor, own[18][:2]), counts,
             'short_quorum_rejections')
    rejected(lambda: certs.attest(cp, vector.descriptor, [own[18][0]]*3), counts,
             'duplicate_certifier_rejections')
    stale = list(own[18][0].replay.index.last)
    stale[1] = next(i for i, payload in enumerate(producer.rows.items[:cp.rows])
                    if json.loads(payload)['slot'] == 1)
    assert stale[1] != opening.ordinal
    malicious = static.Vector(vector.binding, stale)
    rejected(lambda: certs.attest(cp, malicious.descriptor, own[18]), counts,
             'valid_hash_false_latest_rejections')
    for name, prefix in (
            ('missing_raw_rejections', records[:-1]),
            ('extra_raw_rejections', records+[raw.encode_record([])]),
            ('changed_payload_rejections', records[:-1]+[
                raw.encode_record(raw.decode_labels(records[-1]), b'altered payload')])):
        different = replay(suite, prefix, 101)
        rejected(lambda: different.finish(cp), counts, name)
    poisoned = replay(suite, records, 117)
    rejected(lambda: poisoned.append(b'invalid encoding'), counts, 'malformed_raw_rejections')
    rejected(lambda: poisoned.finish(cp), counts, 'poisoned_replay_rejections')

    # Valid but wrong-source openings must also fail through the complete API.
    key = keys[0]
    packet = view.latest(cp, key)
    packet['head']['key']['index'] = past.open(packet['head']['key']['slot'])
    assert reader.latest(cp, key, packet) is None
    counts['complete_api_cross_cut_rejections'] += 1
    counts['profiles'] += 1
    return dict(fanout=b, packing=packing, cuts=list(cuts), rows=cp.rows,
                slots=cp.slots, static_certificates=certs.builds,
                shared_anchor_cuts=anchor_cuts,
                dynamic_index_discarded=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    profiles = [fixture(*p, counts) for p in ((4, 1), (8, 2))]
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  certification_is_external_premise=True, timing_run=False,
                  preserves_original_physical_index_root=False,
                  claims_complete_sota=False, claims_novelty=False)
    data = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(data)
    print(data, end='')


if __name__ == '__main__':
    main()
