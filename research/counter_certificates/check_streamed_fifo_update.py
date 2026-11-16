#!/usr/bin/env python3
"""One-pass bounded frames, old-pin verification and streamed raw phases."""

import argparse
from collections import Counter
from dataclasses import replace
import io
import json
from pathlib import Path
import random
import tempfile

import check_selective_raw as raw
import fifo_buffer_archive as fifo
import fifo_transition as transition
import sharded_fifo_raw as current
import streamed_fifo_frames as framing
from check_cached_raw_audit import query_all
from check_sharded_fifo_raw import image


def stream_packet(before, after, data):
    return transition.StreamUpdate(before, after, framing.Reader(io.BytesIO(data), before.profile))


def exercise(profile, counts):
    writer, control = transition.Writer(profile), transition.Writer(profile)
    verifier, ordinary = transition.Verifier(profile), transition.Verifier(profile)
    rng = random.Random(160011+profile.degree)
    slots = 0
    largest_frames = largest_live = largest_receive_depth = total_bytes = 0
    for ordinal in range(640):
        slot = slots if ordinal < 96 or ordinal % 13 == 0 else rng.randrange(slots)
        slots += int(slot == slots)
        reference = control.append_proven(slot)
        with tempfile.TemporaryFile() as spool:
            before, after = writer.append_streamed(slot, lambda frame: framing.write_frame(spool, frame))
            assert before == reference.before and after == reference.after and writer.frames == []
            size = spool.tell()
            total_bytes += size
            if ordinal < 14 or ordinal % 23 == 0:
                # Full byte strings here are negative-test fixtures only. The
                # accepted streamed run below reads a bounded temporary file.
                spool.seek(0)
                fixture = spool.read()
                extra = io.BytesIO()
                framing.write_frame(extra, fifo.Frame(None, None, ()))
                bad_inputs = (b'', fixture[:-1], fixture+b'x', fixture+extra.getvalue(),
                              ((1 << 64)-2).to_bytes(8, 'big'))
                for data in bad_inputs:
                    saved = verifier.pin, verifier.accepted
                    packet = stream_packet(before, after, data)
                    assert not verifier.advance_stream(slot, packet)
                    assert (verifier.pin, verifier.accepted) == saved
                    counts['truncated_extra_or_oversized_stream_rejections'] += 1
                bad = stream_packet(before, replace(after, root=b'\xff'*profile.digest_bytes), fixture)
                saved = verifier.pin, verifier.accepted
                assert not verifier.advance_stream(slot, bad) and (verifier.pin, verifier.accepted) == saved
                counts['false_streamed_new_pin_rejections'] += 1
            spool.seek(0)
            reader = framing.Reader(spool, profile)
            work = Counter()
            assert transition.compute_stream(before, slot, reader, work) == after
            assert reader.finished and reader.frames == len(reference.frames)
            assert reader.live_frames == 0 and reader.max_live_frames <= after.height+1
            assert work['max_live_receives'] <= after.height+1
            assert reader.bytes_read == size
            maximum = max(8, 1+5*profile.word_bytes+2*(1+profile.digest_bytes),
                          1+2*profile.word_bytes+profile.degree*(1+profile.digest_bytes),
                          1+5*profile.word_bytes+1+profile.digest_bytes+2*profile.pack*profile.word_bytes)
            assert reader.max_request <= maximum
            largest_frames = max(largest_frames, reader.frames)
            largest_live = max(largest_live, reader.max_live_frames)
            largest_receive_depth = max(largest_receive_depth, work['max_live_receives'])
            spool.seek(0)
            packet = transition.StreamUpdate(before, after, framing.Reader(spool, profile))
            assert verifier.advance_stream(slot, packet) and ordinary.advance(slot, reference)
            assert verifier.pin == ordinary.pin == writer.snapshot().pin
            assert packet.frames.live_frames == 0
            counts['bounded_decoded_frame_checks'] += 1
            counts['streamed_and_tuple_pin_agreements'] += 1
    ledger = writer.accounting()
    assert ledger == control.accounting()
    counts['unchanged_stream_writer_cost_ledgers'] += 1
    return dict(degree=profile.degree, pack=profile.pack, threshold=profile.threshold,
                rows=writer.rows, slots=writer.slots, final_height=writer.height,
                largest_cascade_frames=largest_frames, max_live_decoded_frames=largest_live,
                max_live_receives=largest_receive_depth, encoded_transcript_bytes=total_bytes,
                retained_writer_frames=len(writer.frames))


class StreamProducer(current.Producer):
    def __init__(self, suite, mapper):
        self.spools = {}
        super().__init__(suite, mapper)

    def index_update(self, slot):
        if self.rows.count == 1:
            return super().index_update(slot)
        spool = tempfile.TemporaryFile()
        self.spools[self.rows.count-1] = spool
        before, after = self.index.append_streamed(slot, lambda frame: framing.write_frame(spool, frame))
        spool.seek(0)
        return transition.StreamUpdate(before, after, framing.Reader(spool, self.suite.fifo))


def fresh(packet, profile):
    source = packet.update.frames.source
    source.seek(0)
    return replace(packet, update=replace(packet.update, frames=framing.Reader(source, profile)))


def raw_composition(counts):
    profile = fifo.Profile(bits=16, digit_bits=2, pack=8, threshold=32)
    suite = current.Suite(raw.example_suite(), profile, 3)
    producer = StreamProducer(suite, raw.decode_labels)
    auditors = [current.Auditor(suite, raw.decode_labels) for _ in range(suite.config['quorum'])]
    cert, checkpoints, blobs, labels_seen = raw.Certification(suite), [], [], set()

    def publish():
        cp = producer.prepare()
        cert.attest(cp, auditors)
        producer.accept(cp, cert)
        checkpoints.append(cp)

    publish()
    total_spool_bytes = max_live = 0
    for step in range(24):
        labels = [] if step % 5 == 0 else [b'hot', bytes((step,)), b'hot']
        if step == 11:
            labels.extend(b'multi/'+bytes((i,)) for i in range(17))
        blob = raw.encode_record(labels, bytes((step,))*(step % 11))
        blobs.append(blob)
        labels_seen.update(labels)
        producer.append(blob)
        packets = producer.take_packets()
        assert producer.index.frames == []
        for auditor in auditors:
            auditor.begin(blob)
        for packet in packets:
            first = auditors[0]
            before = image(first)
            assert not first.advance(fresh(packet, profile), fault='after_index')
            assert image(first) == before
            counts['streamed_joint_commit_rollbacks'] += 1
            # An extra valid frame is still invalid, even after the expected
            # new root has already been computed. Neither root may commit.
            source = packet.update.frames.source
            source.seek(0)
            fixture = source.read()
            extra = io.BytesIO()
            framing.write_frame(extra, fifo.Frame(None, None, ()))
            bad = replace(packet, update=stream_packet(packet.update.before, packet.update.after,
                                                       fixture+extra.getvalue()))
            assert not first.advance(bad) and image(first) == before
            counts['late_extra_frame_source_rejections'] += 1
            for auditor in auditors:
                item = fresh(packet, profile)
                assert auditor.advance(item)
                assert item.update.frames.live_frames == 0
                assert item.update.frames.max_live_frames <= item.update.after.height+1
                max_live = max(max_live, item.update.frames.max_live_frames)
                counts['accepted_streamed_source_phases'] += 1
            source.seek(0, 2)
            total_spool_bytes += source.tell()
            source.close()
            del producer.spools[packet.update.before.rows]
        assert not producer.spools
        publish()
    cp = checkpoints[-1]
    helper = auditors[0].helper.accounting()
    source_state = (auditors[0].raw.accounting(), auditors[0].rows.accounting())
    producer.detach()
    first = auditor = auditors = None
    keys = [raw.key_for(suite.config['mapper_id'], label) for label in sorted(labels_seen | {b'absent'})]
    reader = current.Reader(suite, cert)
    query_all(suite, producer, reader, checkpoints, blobs, keys, counts, 'detached_streamed')
    return dict(raw_records=cp.raw_count, rows=cp.rows, slots=cp.slots, original_cuts=len(checkpoints),
                max_live_decoded_frames=max_live, generated_spool_bytes=total_spool_bytes,
                current_helper=helper, source_managers=source_state,
                sender_spool_storage_and_bytes_charged=True)


def failed_sink_check(counts):
    writer = transition.Writer(fifo.Profile())

    def fail(frame):
        raise OSError('injected transport failure')

    try:
        writer.append_streamed(0, fail)
    except OSError:
        pass
    else:
        raise AssertionError('ignored a failed proof sink')
    assert writer.detached and writer.frame_sink is None
    try:
        writer.snapshot()
    except ValueError:
        pass
    else:
        raise AssertionError('published from an interrupted streamed writer')
    counts['failed_stream_sink_publication_rejections'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(p, counts) for p in (
        fifo.Profile(bits=64, digit_bits=1, pack=2, threshold=4, digest_bytes=16),
        fifo.Profile(bits=16, digit_bits=2, pack=16, threshold=64),
        fifo.Profile(bits=24, digit_bits=3, pack=8, threshold=64),
        fifo.Profile(bits=16, digit_bits=4, pack=16, threshold=256))]
    assert any(p['largest_cascade_frames'] > p['max_live_decoded_frames'] for p in profiles)
    raw_result = raw_composition(counts)
    failed_sink_check(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles, raw_composition=raw_result,
                  one_pass_bounded_frame_decoder=True, frames_not_collected_by_stream_writer=True,
                  decoded_frame_lifetimes_checked=True, whole_process_peak_or_rss_measured=False,
                  production_network_transport=False, native_durability_implemented=False,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
