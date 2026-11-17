"""Verify external runs during own-source quorum replay and enforce failed-read isolation."""

from collections import Counter
from hashlib import sha256
import json
from random import Random

from check_finite_delegation_certificates import no_private_operations
from check_retained_fifo_source import records
import check_selective_raw as raw
import coarse_rank_source as source
from coarse_rank_streaming import Run, StreamingTape, WordSpool
from coarse_rank_tape import Profile, Tape
import source_checkpoint_certificates as certs


def rejects(call):
    try:
        call()
    except (ValueError, AssertionError):
        return
    raise AssertionError('corrupt external stream accepted')


def footprint(index):
    nodes = [node for level in index.levels for node in level]
    runs = [run for node in nodes for run in node.runs]
    assert all(set(vars(node)) == {'tail', 'runs'} and len(node.tail) < index.p.group for node in nodes)
    assert all(type(run) is Run and type(run.root) is bytes for run in runs)
    assert len(runs) <= len(nodes)*index.p.layout.bits
    assert {run.key for run in runs} == set(index.spool.runs)
    words = sum((run.size+index.p.layout.lanes-1)//index.p.layout.lanes for run in runs)
    assert words == index.spool.words
    return dict(nodes=len(nodes), trusted_descriptors=len(runs), external_live_words=words,
                external_peak_words=index.spool.peak, verified_read_words=index.verified_input_words)


def check():
    counts, context = Counter(), sha256(b'streamed raw role').digest()
    for bits, g, u, k in ((2, 8, 4, 3),(3, 4, 2, 1),(3, 1, 2, 2)):
        p = Profile(context, 12, bits, g, u, k)
        index, truth, rng = StreamingTape(p, WordSpool()), Tape(p), Random(515)
        for i in range(250):
            slot = truth.positions.slots if i % 4 == 0 else rng.randrange(truth.positions.slots)
            index.append(slot)
            truth.append(slot)
            assert index.pin() == truth.pin()
            footprint(index)
            counts['streamed_original_states'] += 1
        counts['verified_sorted_input_runs'] += index.verified_input_runs
    for damage in ('missing','extra','different','reserved_bits'):
        p = Profile(context, 8, 2, 4, 2, 1)
        index = StreamingTape(p, WordSpool())
        for _ in range(7):
            index.append(0)
        words = index.spool.runs[(0,0,0,4)]
        if damage == 'missing':
            words.pop()
        elif damage == 'extra':
            words.append(0)
        elif damage == 'different':
            words[-1] ^= 1 << p.layout.width
        else:
            words[0] |= 1 << p.layout.bits
        rejects(lambda: index.append(0))
        assert index.poisoned
        rejects(index.pin)
        rejects(lambda: index.append(0))
        counts['poisoned_spool_replays'] += 1
    original = raw.example_suite()
    s, rs = source.Suite(original), source.StreamingSuite(original)
    writer = source.Producer(s, raw.decode_labels)
    roles = [source.Auditor(rs, raw.decode_labels) for _ in range(4)]
    assert len({id(role.index.spool) for role in roles}) == 4
    issuers = [source.OwnSourceIssuer(r, sha256(b'streaming'+bytes([i])).digest(), 8)
               for i, r in enumerate(roles)]
    roster = source.Roster(s, [issuer.pin for issuer in issuers])
    for issuer in issuers:
        issuer.bind(roster)
    saved, blobs = [], records()
    for position, blob in enumerate([None]+blobs):
        if blob is not None:
            writer.append(blob)
            for role in roles:
                role.append(blob)
        if position not in (0, 1, 10, 40, len(blobs)):
            continue
        cp = writer.prepare()
        e = cp.sequence
        members = [i for i in range(4) if i != e % 4]
        for i, (r, issuer) in enumerate(zip(roles, issuers)):
            assert r.prepare() == cp
            footprint(r.index)
            if i in members:
                issuer.approve(e, cp)
            else:
                issuer.burn(e)
        bundle = certs.bundle(roster, cp, e, [issuers[i].packet(e) for i in members])
        writer.accept(cp, certs.PublicCertification(roster, [bundle]))
        for role in roles:
            role.finish(cp)
        saved.append((cp, members))
    retained = footprint(roles[0].index)
    archives = [issuer.signer.detach_public() for issuer in issuers]
    for role in roles:
        vars(role).clear()
    for issuer in issuers:
        vars(issuer).clear()
    writer.detach()
    with no_private_operations():
        for cp, members in saved:
            e = cp.sequence
            packet = certs.bundle(roster, cp, e, [archives[i].packet(e) for i in members])
            reader = source.Reader(s, certs.PublicCertification(roster, [packet]))
            expected = raw.expanded(blobs[:cp.raw_count], s)
            for label in (b'hot', b'future-only', b'never'):
                key = raw.key_for(s.config['mapper_id'], label)
                values = expected.get(key, [])
                assert reader.latest(cp, key, writer.latest(cp, key)) == (bool(values), values[-1] if values else None)
                out = reader.range(cp, key, 0, cp.raw_count, writer.range(cp, key, 0, cp.raw_count))
                assert out == values
                counts['detached_quorum_key_histories'] += 1
    return dict(counts=dict(counts), final_one_role=retained, separate_spools=4,
                raw_records=len(blobs), original_cuts=len(saved), timing_run=False, complete_sota_confirmed=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
