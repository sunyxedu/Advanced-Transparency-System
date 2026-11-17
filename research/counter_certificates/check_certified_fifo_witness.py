#!/usr/bin/env python3
"""Run the residual-path witness through two independently certified source logs."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

import check_selective_raw as raw
from check_cold_fifo_witness import residuals
from cold_fifo_witness import Geometry, SourceTrace, label, record
import fifo_buffer_archive as fifo
import retained_cached_index as index
import retained_cached_source as wide
import retained_fifo_source as ordinary
import sharded_fifo_raw as sharded
import source_checkpoint_certificates as certs


class Service:
    def __init__(self, backend, suite, role_type, roster_type, counts):
        self.suite, self.backend, self.counts = suite, backend, counts
        self.writer = backend.Producer(suite, raw.decode_labels)
        self.roles = [role_type(suite, raw.decode_labels) for _ in range(4)]
        self.issuers = [backend.OwnSourceIssuer(
            role, sha256(b'cold-witness-issuer' + bytes([i])).digest(), 8)
            for i, role in enumerate(self.roles)]
        self.roster = roster_type(suite, [issuer.pin for issuer in self.issuers])
        for issuer in self.issuers:
            issuer.bind(self.roster)
        self.cuts = {}

    def append(self, blob):
        self.writer.append(blob)
        steps = self.writer.take_packets()
        for role in self.roles:
            role.begin(blob)
            for step in steps:
                assert role.advance(step)
            self.counts['own_source_phases'] += len(steps)

    def publish(self, oracle):
        cp = self.writer.prepare()
        assert (cp.raw_root, cp.row_root, cp.rows) == (oracle.raw.root, oracle.rows.root,
                                                       oracle.rows.count)
        assert all(role.checkpoint() == cp for role in self.roles)
        attempt = len(self.cuts) + 1
        members = tuple(i for i in range(4) if i != attempt % 4)
        for i, issuer in enumerate(self.issuers):
            if i in members:
                issuer.approve(attempt, cp)
            else:
                issuer.burn(attempt)
        packet = certs.bundle(self.roster, cp, attempt,
                              [self.issuers[i].packet(attempt) for i in members])
        self.writer.accept(cp, certs.PublicCertification(self.roster, [packet]))
        assert self.writer.selected(cp) == cp
        self.cuts[cp] = attempt, members
        self.counts['genuine_quorum_checkpoints'] += 1
        return cp, packet

    def reader(self, packets):
        return self.backend.Reader(self.suite, certs.PublicCertification(self.roster, packets))

    def detach(self):
        self.archives = [issuer.signer.detach_public() for issuer in self.issuers]
        self.writer.detach()
        self.roles = self.issuers = None

    def certificate(self, cp):
        attempt, members = self.cuts[cp]
        packet = certs.bundle(self.roster, cp, attempt,
                              [self.archives[i].packet(attempt) for i in members])
        assert self.roster.verify(cp, packet)
        return packet


def exercise():
    counts = Counter()
    geometry = Geometry(128, 2, 5, 2)
    original = raw.example_suite(threshold=2)
    fifo_profile = fifo.Profile(16, 1, 1, geometry.threshold, 32, 1)
    wide_profile = index.Profile(sha256(b'wide-cold-fifo-witness').digest(), 4, 2, 4)
    standard = Service(ordinary, sharded.Suite(original, fifo_profile, 2),
                       sharded.Auditor, ordinary.Roster, counts)
    selective = Service(wide, wide.Suite(original, wide_profile, 2),
                        wide.Auditor, certs.Roster, counts)
    services = (standard, selective)
    trace = SourceTrace(original)
    blobs, saved = [], []
    key = raw.key_for(original.config['mapper_id'], label(geometry.key))

    def process(batch):
        rows = trace.admit(batch, False)
        for slot in batch:
            blob = record(slot)
            blobs.append(blob)
            for service in services:
                service.append(blob)
        return rows

    def publish():
        current = [service.publish(trace.replay) for service in services]
        assert current[0][0].raw_count == current[1][0].raw_count == len(blobs)
        saved.append(tuple(cp for cp, _ in current))
        return current

    prefill = []
    for batch in geometry.introduce():
        prefill.extend(slot for slot, _ in process(batch))
    publish()
    for batch in geometry.shape(prefill):
        process(batch)
    publish()
    expected_record, = raw.expanded(blobs, original)[key]
    disclosed = []
    for batch in geometry.sweep():
        process(batch)
        for service, (cp, bundle) in zip(services, publish()):
            proof = service.writer.latest(cp, key)
            assert proof['head']['selected'] == cp
            assert service.reader([bundle]).latest(cp, key, proof) == (True, expected_record)
            counts['independent_live_latest'] += 1
            if service is standard:
                path = proof['head']['key']['index']
                lengths = residuals(fifo_profile, path)
                assert all(lengths[j] == geometry.threshold // 2 for j in geometry.levels)
                checked = Counter()
                at, = fifo.verify_batch(cp.index, (geometry.key,), path, checked)
                assert at == trace.replay.index.last[geometry.key]
                assert checked['decoded_pairs'] == sum(lengths.values())
                disclosed.append(checked['decoded_pairs'])
                # Remove a particular complete, authenticated buffer chunk.
                # The *source* reader must reject even with a valid quorum.
                depth = cp.index.height - geometry.levels[0]
                assert path[depth].chunks
                changed = deepcopy(proof)
                changed['head']['key']['index'] = (path[:depth] +
                    (replace(path[depth], chunks=path[depth].chunks[1:]),) + path[depth + 1:])
                assert service.reader([bundle]).latest(cp, key, changed) is None
                counts['missing_authenticated_chunks_rejected'] += 1

    for service in services:
        service.detach()
    # The first working key gets its own later overwrite. Exercise the count
    # and successor boundaries through genuine certificates after retirement.
    work_key = raw.key_for(original.config['mapper_id'], label(geometry.slots // 2))
    for pair in saved:
        expected = raw.expanded(blobs[:pair[0].raw_count], original)
        for service, cp in zip(services, pair):
            anchor = service.writer.selected(cp)
            packets = [service.certificate(cp)]
            if anchor != cp:
                packets.append(service.certificate(anchor))
                counts['later_certified_anchor_cases'] += 1
            for query in (key, work_key):
                latest = service.writer.latest(cp, query)
                history = service.writer.range(cp, query, 0, cp.raw_count)
                assert service.reader(packets).latest(cp, query, latest) == (True, expected[query][-1])
                assert service.reader(packets).range(cp, query, 0, cp.raw_count, history) == expected[query]
                counts['detached_latest_and_complete_histories'] += 1
                if anchor != cp:
                    assert service.reader(packets[:1]).latest(cp, query, latest) is None
                    assert service.reader(packets[1:]).latest(cp, query, latest) is None
                    counts['two_distinct_certificates_necessary'] += 1
    assert counts['later_certified_anchor_cases'] > 0
    return dict(passed=True, raw_records=len(blobs), rows=trace.replay.rows.count,
                cuts_per_service=len(saved), fixed_heights=geometry.levels,
                required_fifo_pairs_per_read=len(geometry.levels) * (geometry.threshold // 2),
                observed_minimum_fifo_pairs=min(disclosed), counts=dict(counts),
                finite_mixed_width_fixture=True, coalesced_source_protocol=False,
                timing_run=False, complete_sota_confirmed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert __debug__
    result = exercise()
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
