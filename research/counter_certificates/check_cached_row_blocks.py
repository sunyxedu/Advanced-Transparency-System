#!/usr/bin/env python3
"""Exact row-block cache checks; no timing, index or source-audit claim."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

from cached_row_blocks import Auditor, Profile, Provider
from linear_belt import Work


def image(auditor):
    return (auditor.count, tuple(auditor.completed), auditor.current.root,
            json.dumps(auditor.accounting(), sort_keys=True),
            repr(auditor.current.peaks.items), repr(auditor.current.regions.items),
            tuple(auditor.current.pairs))


def reject(auditor, ordinal, proof, counts, name):
    before = image(auditor)
    assert auditor.read(ordinal, proof) is None, name
    assert image(auditor) == before, name
    counts[name] += 1


def run(size, counts):
    profile = Profile(sha256(b'own-source').digest(), size)
    writer, auditor = Provider(profile), Auditor(profile)
    other = Auditor(replace(profile, source=sha256(b'other-source').digest()))
    payloads, first_partial, completed_proofs = [], None, {}
    maximum_siblings = maximum_metadata = 0
    for step in range(4*size+7):
        # Include an empty payload, zero bytes, long bodies and repeated bodies.
        payload = (b'' if step % 7 == 0 else b'\0'*97 if step % 5 == 0 else
                   bytes([step % 256])*((step % 11)*31+1))
        payloads.append(payload)
        writer.append(payload)
        auditor.append_own_row(payload)
        other.append_own_row(payload)
        current = auditor.accounting()
        assert current['completed_roots'] == (step+1)//size
        counts['independent_root_and_state_checks'] += 1
        for block, root in enumerate(auditor.completed):
            assert writer.blocks[block].root() == root
        if auditor.current.count:
            assert writer.blocks[-1].root() == auditor.current.root
        if step == 0 and size > 1:
            first_partial = writer.open(0)
        if step == 1 and first_partial is not None:
            reject(auditor, 0, first_partial, counts, 'stale_partial_prefix_rejections')
        for ordinal in sorted({0, step//2, step}):
            generated, verified = Work(), Work()
            proof = writer.open(ordinal, generated)
            assert auditor.read(ordinal, proof, verified) == payloads[ordinal]
            bound = 4*(size+1).bit_length()+4
            assert len(proof.siblings) <= bound
            # The topology/proof work is block-local, including the old first block.
            metadata = generated.accounting()['metadata_steps']+verified.accounting()['metadata_steps']
            assert metadata <= 160*(size+1).bit_length()+160
            maximum_siblings = max(maximum_siblings, len(proof.siblings))
            maximum_metadata = max(maximum_metadata, metadata)
            counts['cached_row_reads'] += 1
            if proof.count == size:
                completed_proofs.setdefault(ordinal, proof)
            if step < 12 or step % 13 == 0:
                for name, changed in (
                        ('changed_payload_rejections', replace(proof, payload=proof.payload+b'changed')),
                        ('wrong_block_rejections', replace(proof, block=proof.block+1)),
                        ('wrong_prefix_rejections', replace(proof, count=proof.count+1)),
                        ('noncanonical_count_rejections', replace(proof, count=True)),
                        ('extra_sibling_rejections', replace(proof, siblings=proof.siblings+(b'\0'*32,))),
                        ('list_path_rejections', replace(proof, siblings=list(proof.siblings)))):
                    # True is not accepted even when the valid prefix is one.
                    reject(auditor, ordinal, changed, counts, name)
                reject(other, ordinal, proof, counts, 'foreign_context_rejections')
                reject(auditor, True, proof, counts, 'bool_ordinal_rejections')
                reject(auditor, step+1, proof, counts, 'unallocated_ordinal_rejections')
    writer.detach()
    for ordinal, payload in enumerate(payloads):
        proof = writer.open(ordinal)
        assert auditor.read(ordinal, proof) == payload
        counts['detached_all_ordinal_reads'] += 1
    for ordinal, proof in completed_proofs.items():
        assert auditor.read(ordinal, proof) == payloads[ordinal]
        counts['completed_proof_reuse_after_growth'] += 1
    archive = writer.accounting()
    assert auditor.max_internal_hashes <= 5
    return dict(block_size=size, rows=len(payloads), auditor=auditor.accounting(),
                archive=archive, maximum_siblings=maximum_siblings,
                maximum_metadata_steps=maximum_metadata)


def boundary_checks(counts):
    profile = Profile(sha256(b'limits').digest(), 2, counter_bits=3)
    writer, auditor = Provider(profile), Auditor(profile)
    for _ in range(profile.limit):
        writer.append(b'')
        auditor.append_own_row(b'')
    before = image(auditor)
    for append in (writer.append, auditor.append_own_row):
        try:
            append(b'beyond')
        except AssertionError:
            pass
        else:
            raise AssertionError('counter overflow accepted')
        counts['append_overflow_rejections'] += 1
    assert writer.count == profile.limit and image(auditor) == before
    proof = writer.open(0)
    for invalid in (-1, 1 << 100, 0.0, None):
        reject(auditor, invalid, proof, counts, 'invalid_ordinal_rejections')
    for bad in (replace(proof, block=-1), replace(proof, payload='not bytes'),
                replace(proof, siblings=(b'bad',)*100), object()):
        reject(auditor, 0, bad, counts, 'malformed_opening_rejections')
    empty = Auditor(profile)
    reject(empty, 0, proof, counts, 'empty_stream_rejections')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [run(1 << power, counts) for power in range(9)]
    boundary_checks(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  requires_independently_validated_rows=True,
                  ordinal_freshness_must_come_from_index=True,
                  helper_is_standard_composition=True, claims_novelty=False,
                  claims_complete_sota=False, timing_run=False)
    text = json.dumps(result, sort_keys=True, indent=2)+'\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
