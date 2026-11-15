#!/usr/bin/env python3
"""General raw semantics and exact public identities with private word tries."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import check_selective_raw as raw
from check_wide_raw import legacy_identity
import wide_raw as wide
from word_trie_locator import WordTrie


class Suite(wide.Suite):
    def __init__(self, *args, private_seed=0, collide=False, **kwargs):
        self.private_seed, self.collide = private_seed, collide
        super().__init__(*args, **kwargs)

    def make_locator(self, seed):
        return WordTrie(256, seed+self.private_seed, self.w, self.collide)


def example_suite(b=2, t=1, threshold=64):
    previous = wide.example_suite(b, t, threshold)
    return Suite(previous.config, previous.source, b, t, threshold)


def exact_public_identities(counts):
    previous = wide.example_suite(2, 2)
    suites = [previous]+[Suite(previous.config, previous.source, 2, 2, 64,
                              private_seed=seed, collide=collide)
                         for seed, collide in ((17, False), (41, True))]
    assert all(s.ctx == previous.ctx and s.p.identity == previous.p.identity for s in suites)
    producers = [raw.Producer(s, raw.decode_labels) for s in suites]
    replays = [[raw.Replay(s, raw.decode_labels) for _ in range(3)] for s in suites]
    certs = [raw.Certification(s) for s in suites]
    records = [raw.encode_record([], b''), raw.encode_record([b'a', b'a', b'']),
               raw.encode_record([b'b', b'new\x00key'], bytes(range(256))),
               raw.encode_record([b'fanout:'+str(i).encode() for i in range(96)]),
               raw.encode_record([b'x'*4096, b'a']),
               raw.encode_record([b'fanout:'+str(i).encode() for i in range(0, 96, 3)])]
    roots = []
    for i in range(len(records)+1):
        if i:
            for producer, group in zip(producers, replays):
                producer.append(records[i-1])
                for replay in group:
                    replay.append(records[i-1])
        checkpoints = [raw.publish(p, r, c, counts) for p, r, c in zip(producers, replays, certs)]
        identities = [cp.identity(s.p) for cp, s in zip(checkpoints, suites)]
        assert identities[0] == identities[1] == identities[2]
        assert len({(cp.raw_root, cp.row_root, cp.index_root) for cp in checkpoints}) == 1
        roots.append(identities[0].hex())
    cp = checkpoints[0]
    proofs = []
    for producer in producers:
        key = raw.key_for(previous.config['mapper_id'], b'a')
        proof = producer.latest(cp, key)
        proofs.append(proof)
        assert raw.Reader(previous, certs[0]).latest(cp, key, proof) is not None
    assert proofs[0] == proofs[1] == proofs[2]
    for producer in producers[1:]:
        producer.locator.check()
    return {'checkpoint_encodings_equal': len(roots), 'identities': roots,
            'old_proof_equalities': 2, 'private_variants': 2,
            'word_locator_state': [p.locator.accounting() for p in producers[1:]]}


def run(legacy_source):
    counts = Counter()
    fixtures = [raw.check_fixture(2, 1, 200, counts, example_suite),
                raw.check_fixture(2, 2, 120, counts, example_suite),
                raw.check_fixture(2, 16, 24, counts, example_suite)]
    raw.check_failures(counts, example_suite)
    public = exact_public_identities(counts)
    sources = [Path(__file__), Path(__file__).with_name('word_trie_locator.py'), Path(raw.__file__)]
    return {'counts': dict(counts), 'fixtures': fixtures, 'public_identities': public,
            'legacy_default': legacy_identity(legacy_source),
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
            'certification_is_external_premise': True, 'performance_measurement': False,
            'claims_complete_sota': False, 'claims_novelty': False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--legacy-source', type=Path, required=True)
    args = parser.parse_args()
    result = run(args.legacy_source)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'counts': result['counts'],
                      'checkpoint_equalities': result['public_identities']['checkpoint_encodings_equal']}))


if __name__ == '__main__':
    main()
