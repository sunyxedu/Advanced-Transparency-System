#!/usr/bin/env python3
"""Full original-root raw queries with collection disabled by a finite profile."""

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import check_selective_raw as raw
from check_word_trie_raw import Suite
import wide_raw as wide


def run():
    base = wide.example_suite(2, 16)
    suite = Suite(base.config, base.source, 2, 16, base.limit+1)
    producer = raw.Producer(suite, raw.decode_labels)
    replayers = [raw.Replay(suite, raw.decode_labels) for _ in range(3)]
    cert, counts = raw.Certification(suite), Counter()
    records = [raw.encode_record([], b''),
               raw.encode_record([b'key:'+str(i).encode() for i in range(72)])]
    records += [raw.encode_record([b'key:'+str(i % 72).encode(), b'a', b'a'], bytes([i]))
                for i in range(26)]
    records += [raw.encode_record([b'future', b'\x00binary', b'x'*4096]),
                raw.encode_record([b'a', b'future'])]
    checkpoints = [raw.publish(producer, replayers, cert, counts)]
    for record in records:
        producer.append(record)
        for replay in replayers:
            replay.append(record)
        checkpoints.append(raw.publish(producer, replayers, cert, counts))
    store = producer.store
    assert not producer.retention.frozen and not producer.retention.anchors
    assert not producer.retention.collections
    assert len(store.young) == store.next_uid
    for cp in checkpoints:
        assert cp.index.root.root in store.young
        assert producer.selected(cp) == cp
    storage = dict(rows=producer.rows.count, checkpoints=len(checkpoints),
                   objects=len(store.young), body_bytes=store.work['allocated_body_bytes'],
                   digest_bytes=suite.p.digest_bytes, header_bytes=suite.p.header_bytes,
                   collection_count=0, threshold=suite.selective['freeze'],
                   source_count_limit=suite.limit)
    producer.detach()
    del replayers
    reader = raw.Reader(suite, cert)
    for cp in checkpoints:
        expected = raw.expanded(records[:cp.raw_count], suite)
        for label in (b'', b'a', b'key:0', b'key:71', b'future', b'absent'):
            key = raw.key_for(suite.config['mapper_id'], label)
            entries = expected.get(key, [])
            proof = producer.latest(cp, key)
            assert proof['head']['selected'] == cp
            assert reader.latest(cp, key, proof) == (bool(entries), entries[-1] if entries else None)
            counts['exact_original_root_latest'] += 1
            if not entries:
                assert reader.suffix_absence(cp, key, 0, proof)
                counts['exact_original_root_absence'] += 1
            for lo, hi in ((0, cp.raw_count), (cp.raw_count//3, 2*cp.raw_count//3)):
                rp = producer.range(cp, key, lo, hi)
                answer = [item for item in entries if lo <= item['raw_position'] < hi]
                assert reader.range(cp, key, lo, hi, rp) == answer
                counts['exact_original_root_ranges'] += 1
                if answer:
                    bad = deepcopy(rp)
                    bad['records'].pop()
                    assert reader.range(cp, key, lo, hi, bad) is None
                    counts['omitted_original_range_rejections'] += 1
    for old, new in zip(checkpoints, checkpoints[1:]):
        assert reader.extension(old, new, producer.extension(old, new)) is True
        counts['original_extensions'] += 1
    sources = [Path(__file__), Path(raw.__file__), Path(__file__).with_name('word_trie_locator.py')]
    return {'counts': dict(counts), 'storage': storage,
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
            'all_original_physical_roots_retained': True,
            'later_anchor_used': False, 'current_state_destroyed': True,
            'certification_is_external_premise': True, 'performance_measurement': False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = run()
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'counts': result['counts'], 'storage': result['storage']}))


if __name__ == '__main__':
    main()
