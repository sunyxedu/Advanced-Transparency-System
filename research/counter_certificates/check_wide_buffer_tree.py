#!/usr/bin/env python3
"""Full selective-radix correctness/accounting with wide pending headers.

Independent current-image audits and movement counters are diagnostic state.
Old queries use immutable captures only. This is not a raw-byte adapter or a
native performance experiment.
"""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path

import check_selective_buffer_tree as radix
from wide_buffer_tree import Index, verify


def scenario(t, distinct, rounds):
    index = Index(256, 4, 2, t)
    sequence = radix.input_sequence('shuffle', distinct, rounds, 107+t)
    sequence += radix.input_sequence('hot', distinct, 1, 301+t)[distinct:]
    expected, histories, saved = {}, [{}], []
    counts = Counter()
    for row, slot in enumerate(sequence):
        index.assign(slot)
        expected[slot] = row
        index.audit(expected)
        counts['own_image_checks'] += 1
        if (row+1) % 17 == 0 or row+1 == len(sequence):
            cp = index.publish()
            histories.append(dict(expected))
            if cp % 3 == 0:
                old = index.detach()
                for key in sorted(set([0, slot, index.distinct//2, index.distinct])):
                    proof = old.prove(cp, key)
                    assert verify(old.p, old.spans, old.checkpoints[cp][0], key, proof) == (True, expected.get(key))
                    saved.append((cp, key, proof))
    index.audit(expected)
    archive = index.detach()
    accounting = {'assignments': index.rows, 'forwards': index.events['forwards'],
                  'forwarded_pairs': index.events['forwarded_pairs'],
                  'sum_origin_heights': sum(index.origin_heights), 'nodes': len(index.nodes),
                  'hash_calls': index.online_hashes(),
                  'hash_bound': ((15*index.p.b+3)*len(index.nodes)+41*index.rows+
                                 57*index.events['forwards']+len(index.checkpoints)),
                  'mixed_local_images': len(index.mixed_headers),
                  'maximum_receive_hashes': index.events['max_receive_short_hashes'],
                  'routing_splits': sum(n.pending.tree.events['splits'] for n in index.nodes),
                  'routing_merges': sum(n.pending.tree.events['merges'] for n in index.nodes),
                  'routing_rebuilt_entries': sum(n.pending.tree.events['rebuilt_entries'] for n in index.nodes),
                  'multiword_selector_nodes': sum(n.pending.p.selector_words > 1 for n in index.nodes)}
    assert accounting['forwards'] and accounting['routing_splits']
    assert accounting['forwarded_pairs'] <= accounting['sum_origin_heights']
    assert accounting['hash_calls'] <= accounting['hash_bound']
    for node in index.nodes:
        node.pending.values.clear()
        node.pending.pages.clear()
        node.pending.tree.nodes.clear()
        node.pending.tree.free.clear()
        node.pending.selectors.clear()
        node.pending.checkpoints.clear()
        node.directory.pages.clear()
        node.directory.checkpoints.clear()
    index.nodes.clear()
    index.headers.clear()
    index.checkpoints.clear()
    index.source_slots.clear()
    index.root_refs.clear()
    index.moves.clear()
    for cp, key, original in saved:
        proof = archive.prove(cp, key)
        assert proof == original
        assert verify(archive.p, archive.spans, archive.checkpoints[cp][0], key, proof) == (True, histories[cp].get(key))
        counts['exact_old_proof_equalities'] += 1
    for cp, (root, checkpoint) in enumerate(archive.checkpoints):
        expected = histories[cp]
        queries = sorted(set([0, checkpoint.distinct, checkpoint.distinct+1]+[
            key for key in range(0, checkpoint.distinct, max(1, checkpoint.distinct//7))]))
        for key in queries:
            proof = archive.prove(cp, key)
            assert verify(archive.p, archive.spans, root, key, proof) == (True, expected.get(key))
            counts['historical_queries'] += 1
            counts['maximum_steps'] = max(counts['maximum_steps'], len(proof.steps))
            counts['maximum_proof_bodies'] = max(counts['maximum_proof_bodies'], radix.proof_bodies(proof))
            wrong = bytes([root[0] ^ 1])+root[1:]
            assert not verify(archive.p, archive.spans, wrong, key, proof)[0]
            counts['wrong_root_rejections'] += 1
            malformed = replace(proof, checkpoint=replace(checkpoint, assignments=True))
            assert not verify(archive.p, archive.spans, root, key, malformed)[0]
            counts['malformed_checkpoint_rejections'] += 1
            if proof.steps:
                final = proof.steps[-1]
                bad = replace(final, pending=replace(final.pending, answer=final.pending.answer+1))
                changed = replace(proof, steps=proof.steps[:-1]+(bad,))
                assert not verify(archive.p, archive.spans, root, key, changed)[0]
                counts['changed_row_rejections'] += 1
                changed = replace(proof, steps=proof.steps[:-1])
                assert not verify(archive.p, archive.spans, root, key, changed)[0]
                counts['truncated_path_rejections'] += 1
            if len(proof.steps) > 1:
                first = proof.steps[0]
                d = first.directory
                bad_ref = replace(d.field.child, hid=d.field.child.hid+1)
                bad_d = replace(d, field=replace(d.field, child=bad_ref))
                changed = replace(proof, steps=(replace(first, directory=bad_d),)+proof.steps[1:])
                assert not verify(archive.p, archive.spans, root, key, changed)[0]
                counts['changed_child_rejections'] += 1
                assert not verify(archive.p, archive.spans, root, key,
                                  replace(proof, steps=tuple(reversed(proof.steps))))[0]
                counts['reversed_path_rejections'] += 1
    return {'packing': t, 'distinct': distinct, 'accounting': accounting, 'checks': dict(counts)}


def run():
    files = [Path(__file__), Path(__file__).with_name('wide_buffer_tree.py'),
             Path(__file__).with_name('wide_pending_buffer.py'),
             Path(__file__).with_name('check_selective_buffer_tree.py')]
    return {'scope': 'wide pending maps in the actual selective radix index; no timings',
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
            'profiles': [scenario(1, 32, 2), scenario(4, 48, 2), scenario(16, 96, 1)],
            'limits': ['source input is typed stable-slot assignments, not arbitrary raw bytes',
                       'all-original-root archive here; new wire/collector integration pending',
                       'certification, concrete PQ parameters and complete SOTA remain external']}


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
