#!/usr/bin/env python3
"""Full own-byte raw semantics over reclaimed wide fusion-buffer roots.

The existing general-input adversarial query suite is reused with an
explicitly bound wide Suite. This is correctness evidence, not a signer,
parameter estimate, native benchmark or complete SOTA result.
"""

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch

import check_selective_raw as raw
import check_selective_buffer_tree as radix
import wide_buffer_tree as tree
import wide_raw as wide


def independent_replay_guard(counts):
    suite = wide.example_suite()
    producer = raw.Producer(suite, raw.decode_labels)
    replayers = [raw.Replay(suite, raw.decode_labels) for _ in range(3)]
    cert = raw.Certification(suite)
    raw.publish(producer, replayers, cert, counts)
    records = [raw.encode_record([], b''), raw.encode_record([b'a', b'a', b'']),
               raw.encode_record([b'b', b'c'], bytes(range(256))),
               raw.encode_record([b'key:'+str(i).encode() for i in range(18)]),
               raw.encode_record([b'a', b'new\x00label'], b'payload')]
    for record in records:
        with patch.object(radix.Index, 'assign', side_effect=AssertionError('producer assign')):
            with patch.object(radix.Index, 'receive', side_effect=AssertionError('producer receive')):
                for replay in replayers:
                    replay.append(record)
        producer.append(record)
        assert all(replay.index.root.ref == producer.index.root.ref for replay in replayers)
        counts['replay_without_producer_transitions'] += len(replayers)
    cp = raw.publish(producer, replayers, cert, counts)
    other = wide.Suite(suite.config, suite.source, 2, 1, 64, word_bits=1024, arity=4)
    assert other.ctx != suite.ctx and other.p.identity != suite.p.identity
    key = raw.key_for(suite.config['mapper_id'], b'a')
    proof = producer.latest(cp, key)
    assert raw.Reader(other, raw.Certification(other)).latest(cp, key, proof) is None
    counts['foreign_word_profile_rejections'] += 1


def legacy_identity(path):
    if path is None:
        return None
    spec = importlib.util.spec_from_file_location('legacy_selective_raw_reference', path)
    old = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = old
    spec.loader.exec_module(old)
    a, b = old.example_suite(4, 2), raw.example_suite(4, 2)
    assert (a.ctx, a.source_ctx, a.p.identity, a.p.nil) == (b.ctx, b.source_ctx, b.p.identity, b.p.nil)
    pa, pb = old.Producer(a, old.decode_labels), raw.Producer(b, raw.decode_labels)
    ra = [old.Replay(a, old.decode_labels) for _ in range(3)]
    rb = [raw.Replay(b, raw.decode_labels) for _ in range(3)]
    ca, cb = old.Certification(a), raw.Certification(b)
    counts = Counter()
    checkpoints = []
    for i in range(13):
        if i:
            record = raw.encode_record([b'a', str(i % 4).encode(), b''], bytes([i]))
            pa.append(record)
            pb.append(record)
            for replay in ra+rb:
                replay.append(record)
        xa = old.publish(pa, ra, ca, counts)
        xb = raw.publish(pb, rb, cb, counts)
        assert xa.identity(a.p) == xb.identity(b.p)
        assert (xa.raw_root, xa.row_root, xa.index_root, xa.index) == (
            xb.raw_root, xb.row_root, xb.index_root, xb.index)
        checkpoints.append(xb.identity(b.p).hex())
    return {'reference_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'exact_checkpoint_identities': len(checkpoints), 'identities': checkpoints}


def run(legacy_source=None):
    counts = Counter()
    fixtures = [raw.check_fixture(2, 1, 200, counts, wide.example_suite),
                raw.check_fixture(2, 2, 120, counts, wide.example_suite),
                raw.check_fixture(2, 16, 24, counts, wide.example_suite)]
    raw.check_failures(counts, wide.example_suite)
    independent_replay_guard(counts)
    assert counts['nonadjacent_successor_rejections'] > 0
    assert counts['repair_as_event_rejections'] > 0
    assert counts['future_key_old_absence'] > 0
    files = [Path(__file__), Path(__file__).with_name('wide_raw.py'),
             Path(__file__).with_name('wide_retention.py'), Path(raw.__file__), Path(tree.__file__)]
    return {'scope': 'own raw bytes, complete old queries and reclaimed wide roots; no timing',
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
            'counts': dict(counts), 'fixtures': fixtures, 'legacy_identity': legacy_identity(legacy_source),
            'own_raw_replay': True, 'current_only_replay': True,
            'original_source_queries_after_reclamation': True,
            'certification_is_external_premise': True, 'certificate_signatures_implemented': False,
            'claims_concrete_security': False, 'claims_complete_sota': False,
            'claims_novelty': False, 'performance_measurement': False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--legacy-source', type=Path)
    args = parser.parse_args()
    result = run(args.legacy_source)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'counts': result['counts'],
                      'automatic_collections': sum(f['automatic_collections'] for f in result['fixtures'])}))


if __name__ == '__main__':
    main()
