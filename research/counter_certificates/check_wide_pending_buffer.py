#!/usr/bin/env python3
"""Exact wide-control pending-map proofs over old cyclic short pages.

These are correctness, framing and finite operation checks. Arbitrary-width
Python arithmetic and SHAKE framing are not deployment or speed parameters.
"""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import random

from check_fusion_microtree import audit
from wide_pending_buffer import Pending, Profile, verify


def fixture(w, k, b, t, rounds):
    p = Profile(w, k, b, t)
    writer = Pending(p)
    expected, histories, saved = {}, [{}], []
    counts = Counter()
    rng = random.Random(w+k+t)
    sequence = 0

    def inspect():
        physical = [None if f.key is None else (f.key, f.row) for f in writer.values]
        index = {f.key: (f.slot, f.row) for f in writer.values if f.key is not None}
        assert {key: value for key, (_, value) in index.items()} == expected
        height = audit(writer.tree, physical, index)
        header = writer.checkpoints[-1][1]
        assert len(header.encode(p)) == p.header_bytes <= 16*p.digest_bytes
        for slot, field in enumerate(writer.values):
            page, ordinal = p.selected(header.selectors, slot)
            assert writer.pages[header.pages[page].page].entries[ordinal] == field
        assert len(writer.free) == p.p-len(expected) and len(set(writer.free)) == len(writer.free)
        assert all(writer.values[i].key is None for i in writer.free)
        assert all(len(page.entries) <= 5*p.p//4 for page in writer.pages)
        counts['invariant_states'] += 1
        counts['maximum_height'] = max(counts['maximum_height'], height)

    def receive(operations):
        cp = writer.receive(operations)
        for key, row in operations:
            if row is None:
                del expected[key]
            else:
                expected[key] = row
        histories.append(dict(expected))
        inspect()
        if cp % 9 == 0:
            keys = sorted(expected)
            queries = sorted(set([0, 10*p.p]+keys[::max(1, len(keys)//3)]))
            archive = writer.detach()
            for key in queries:
                proof = archive.query(cp, key)
                assert verify(p, writer.checkpoints[cp][0], key, proof) == (True, expected.get(key))
                saved.append((cp, key, proof))
        return cp

    inspect()
    # Sorted and reverse-sorted insertions force routing splits while slots
    # are allocated independently of subsequent minimum-key changes.
    for first in range(0, p.p, t):
        batch = []
        for key in range(first, min(first+t, p.p)):
            sequence += 1
            batch.append((2*key+1, sequence))
        receive(batch)
    keys = sorted(expected)
    for first in range(0, len(keys), t):
        batch = []
        for key in keys[first:first+t]:
            sequence += 1
            batch.extend([(key, None), (key+4*p.p, sequence)])
        receive(batch)
    for _ in range(rounds):
        shadow = dict(expected)
        batch = []
        for _ in range(rng.randint(1, 2*t)):
            if shadow and (len(shadow) == p.p or rng.randrange(3) == 0):
                key = rng.choice(sorted(shadow))
                del shadow[key]
                batch.append((key, None))
            else:
                key = rng.randrange(8*p.p)
                sequence += 1
                shadow[key] = sequence
                batch.append((key, sequence))
        receive(batch)
    keys = sorted(expected)
    for first in range(0, len(keys), t):
        receive([(key, None) for key in keys[first:first+t]])

    # A valid prefix followed by a bad operation must not mutate page,
    # selector, routing or published state.
    before = (writer.tree.capture(), tuple(writer.values), tuple(writer.selectors),
              len(writer.checkpoints), tuple(len(page.entries) for page in writer.pages),
              writer.ledger.calls)
    try:
        writer.receive([(1, 99), (2, None)])
    except ValueError:
        pass
    else:
        raise AssertionError('accepted missing deletion')
    after = (writer.tree.capture(), tuple(writer.values), tuple(writer.selectors),
             len(writer.checkpoints), tuple(len(page.entries) for page in writer.pages),
             writer.ledger.calls)
    assert before == after
    counts['atomic_invalid_receives'] += 1

    archive = writer.detach()
    hashes, source_events, routing_events = writer.ledger.calls, dict(writer.events), dict(writer.tree.events)
    writer.pages.clear()
    writer.values.clear()
    writer.selectors.clear()
    writer.tree.nodes.clear()
    writer.tree.free.clear()
    writer.checkpoints.clear()
    for cp, key, old_proof in saved:
        proof = archive.query(cp, key)
        assert proof == old_proof
        assert verify(p, archive.checkpoints[cp][0], key, proof) == (True, histories[cp].get(key))
        counts['exact_old_proof_equalities'] += 1
    for cp, (root, header) in enumerate(archive.checkpoints):
        expected = histories[cp]
        keys = sorted(expected)
        queries = sorted(set([0, 10*p.p]+keys[::max(1, len(keys)//4)]))
        for key in queries:
            proof = archive.query(cp, key)
            assert verify(p, root, key, proof) == (True, expected.get(key))
            counts['historical_queries'] += 1
            counts['hits' if key in expected else 'gaps'] += 1
            counts['maximum_field_openings'] = max(counts['maximum_field_openings'], len(proof.openings))
            variants = [replace(proof, answer=999999 if proof.answer is None else proof.answer+1),
                        replace(proof, header=replace(header, routing=header.routing[:-1]))]
            if proof.openings:
                first = proof.openings[0]
                changed = replace(first, chunk=replace(first.chunk, owner=first.chunk.owner+1))
                variants.extend([replace(proof, openings=proof.openings[:-1]),
                                 replace(proof, openings=proof.openings+(first,)),
                                 replace(proof, openings=(changed,)+proof.openings[1:])])
            for bad in variants:
                assert not verify(p, root, key, bad)[0]
                counts['altered_packets_rejected'] += 1
            if cp+1 < len(archive.checkpoints):
                assert not verify(p, archive.checkpoints[cp+1][0], key, proof)[0]
                counts['cross_checkpoint_rejections'] += 1
    assert source_events['page_cycles'] and routing_events['splits'] and routing_events['merges']
    return {'word_bits': w, 'arity': k, 'fanout': b, 'packing': t,
            'physical_fields': p.p, 'selector_words': p.selector_words,
            'digest_bytes': p.digest_bytes, 'header_bytes': p.header_bytes,
            'pool_slots': p.micro.pool, 'checks': dict(counts),
            'hash_calls': hashes, 'source_events': source_events, 'routing_events': routing_events}


def run():
    files = [Path(__file__), Path(__file__).with_name('wide_pending_buffer.py'),
             Path(__file__).with_name('fusion_microtree.py'),
             Path(__file__).with_name('check_selective_packed_buffer.py')]
    return {'scope': 'actual cyclic-page proofs with captured wide routing controls; no timing',
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
            'profiles': [fixture(256, 4, 2, 1, 60), fixture(256, 4, 2, 4, 72),
                         fixture(256, 4, 2, 16, 40), fixture(4096, 8, 2, 2, 20)],
            'limits': ['full source replay/certificate premises remain external',
                       'all local original roots retained; no new collector yet',
                       'no outer radix/full raw-log adapter for this encoding yet',
                       'large digest framing constants are not security or deployment choices']}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = run()
    if args.output:
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
