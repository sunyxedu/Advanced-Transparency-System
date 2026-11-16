#!/usr/bin/env python3
"""Fail closed when a committing callee raises before or after installation."""

import argparse
from collections import Counter
import json
from pathlib import Path

import cached_selective_index as index
import cached_selective_source as source
import check_selective_raw as raw
from check_cached_selective_source import CONTEXT, blocked, image, reject


def fixture(suite):
    writer, role = source.Producer(suite, raw.decode_labels), source.Auditor(suite, raw.decode_labels)
    payload = raw.encode_record([b'new key'], b'own source')
    writer.append(payload)
    role.begin(payload)
    return writer, role, writer.take_packets()[0]


def exercise(counts):
    suite = source.Suite(raw.example_suite(), index.Profile(CONTEXT, 4, 1, 2), 2)
    for name in ('index', 'helper'):
        for install in (True, False):
            writer, role, packet = fixture(suite)
            callee = getattr(role, name)
            original = callee.commit

            def broken(plan, *args, original=original, install=install, **kwargs):
                if install:
                    original(plan, *args, **kwargs)
                raise RuntimeError('injected unexpected commit-boundary failure')

            callee.commit = broken
            assert role.advance(packet) is False
            assert role.poisoned, (name, install, 'unexpected commit failure not poisoned')
            assert not role.accepts(writer.prepare()) and role.advance(packet) is False
            blocked(role, counts)
            counts['unexpected_commit_failure_poisoning'] += 1
    writer, role, packet = fixture(suite)
    for fault in ('helper_root', 'after_helper'):
        reject(role, packet, counts, 'documented_helper_fault_full_rollback', fault=fault)
    reject(role, packet, counts, 'prepared_index_failure_full_rollback', index_fault='before_commit')
    assert role.advance(packet) and not role.poisoned
    counts['normal_update_after_recoverable_faults'] += 1


def capacity(counts):
    original = raw.example_suite()
    small = raw.Suite(original.config, dict(original.source, word_bits=8, budget_bits=7, count_limit=20))
    short = index.Profile(CONTEXT, 4, 1, 2, address_bits=8)
    try:
        source.Suite(small, short, 0)
    except AssertionError:
        counts['insufficient_header_budget_rejection'] += 1
    else:
        raise AssertionError('source limit admitted without the sufficient header allowance')
    p = index.Profile(CONTEXT, 4, 1, 2, address_bits=10)
    suite = source.Suite(small, p, 0)
    writer, role = source.Producer(suite, raw.decode_labels), source.Auditor(suite, raw.decode_labels)
    while role.rows.count < small.limit:
        blob = raw.encode_record([], b'marker only')
        writer.append(blob)
        role.begin(blob)
        assert all(role.advance(packet) for packet in writer.take_packets())
        assert role.accepts(writer.prepare())
        writer.pending = None
        counts['small_admitted_profile_source_phases'] += 1
    before = image(role)
    try:
        role.begin(raw.encode_record([], b'overflow'))
    except AssertionError:
        assert image(role) == before
        counts['source_counter_exhaustion_rejection'] += 1
    else:
        # The source state machine may admit the raw input and reject its first
        # canonical phase; no partial checkpoint is permitted in either case.
        blocked(role, counts)
        counts['source_counter_exhaustion_blocks_checkpoint'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    assert __debug__, 'Assertions are part of this diagnostic.'
    counts = Counter()
    exercise(counts)
    capacity(counts)
    result = dict(status='passed', counts=dict(sorted(counts.items())),
                  timing_run=False, claims_complete_sota=False, durable_recovery_implemented=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
