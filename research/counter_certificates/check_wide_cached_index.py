#!/usr/bin/env python3
"""Replay the shared independent oracle against the wide cached backend."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

import check_cached_selective_index as harness
from check_wide_node_journal import fingerprint
import wide_cached_index as index
import wide_pending_buffer as pending


def bad_routing(counts):
    p = index.Profile(sha256(b'wide-cached-query-mutations').digest(), 4, 1, 2)
    writer = index.Writer(p)
    pins = []
    for i in range(64):
        writer.append(i)
        pins.append(writer.pin)
    for i in range(64):
        writer.append(i)
    current = writer.pin
    archive = writer.detach()
    for slot in range(64):
        proof = archive.prove(current, slot)
        assert index.verify(p, current, slot, proof) == (True, 64+slot)
        assert proof.steps
        step = proof.steps[0]
        body = step.pending.header.routing
        changed = replace(step.pending.header, routing=body[:-1]+bytes((body[-1] ^ 1,)))
        bad = replace(step, pending=replace(step.pending, header=changed))
        assert not index.verify(p, current, slot, replace(proof, steps=(bad,)+proof.steps[1:]))[0]
        missing = replace(step, pending=replace(step.pending, openings=step.pending.openings[:-1]))
        assert not index.verify(p, current, slot, replace(proof, steps=(missing,)+proof.steps[1:]))[0]
        extra = replace(step, pending=replace(step.pending, openings=step.pending.openings+step.pending.openings[:1]))
        assert not index.verify(p, current, slot, replace(proof, steps=(extra,)+proof.steps[1:]))[0]
        old = archive.prove(pins[-1], slot)
        assert not index.verify(p, current, slot, replace(old, pin=current))[0]
        assert isinstance(step.pending, pending.Query)
        counts['altered_routing_control_rejections'] += 1
        counts['missing_or_extra_fusion_fields'] += 2
        counts['genuine_old_pin_rejections'] += 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    # Test dependency injection only. Product verifiers bind their backend
    # in application code and a domain-separated profile, never a packet.
    old_index, old_fingerprint = harness.index, harness.upper_fingerprint
    harness.index, harness.upper_fingerprint = index, fingerprint
    counts = Counter()
    try:
        profiles = [harness.fixture(b, t, cut, counts) for b, t, cut in
                    ((2, 1, 1), (4, 1, 2), (4, 2, 4), (8, 1, 3))]
        harness.finite(counts)
        bad_routing(counts)
    finally:
        harness.index, harness.upper_fingerprint = old_index, old_fingerprint
    assert max(p['maximum_cascade'] for p in profiles) >= 2
    result = dict(passed=True, counts=dict(counts), profiles=profiles,
                  actual_wide_fusion_backend=True, direct_all_original_index_roots=True,
                  geometric_reclamation=False, timing_run=False, claims_complete_sota=False,
                  claims_novelty=False, concrete_pq_security=False)
    Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts))))


if __name__ == '__main__':
    main()
