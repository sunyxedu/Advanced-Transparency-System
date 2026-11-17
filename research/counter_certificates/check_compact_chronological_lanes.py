"""Check duplicate-preserving one-child routing on live and old source-derived rows."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from random import Random

from check_broadcast_cascade_witness import check_profile
from compact_chronological_lanes import Archive, Buffer, verify
import ordered_fifo_generation as ordered


def rejects(action, counts):
    try:
        action()
    except ValueError:
        counts['rejected_invalid_openings_or_inputs'] += 1
        return
    raise AssertionError('invalid input accepted')


def latest(pairs, key):
    return next((row for slot, row in reversed(pairs) if slot == key), None)


def local_profile(degree, pack, counts):
    p = ordered.Profile(2*degree*pack, pack)
    arena, shift = Archive(p), 2
    buf = Buffer(arena, 17, 0, shift, degree)
    allowed = degree << shift
    rng = Random(61*degree + pack)
    packets = [[0], [0], [4], [5]]
    packets.extend([rng.randrange(allowed) for _ in range(rng.randint(1, pack))]
                   for _ in range(118))
    snaps, pending = [], []
    row = 0

    def save(number):
        view = buf.capture(p.hash(b'D', ordered.word(number)))
        assert not arena.full_at and buf.core.watermark == row
        assert buf.active.bit_count() == buf.count == len(pending) < degree*pack
        assert [pair for i, pair in enumerate(buf.core.pending) if buf.active & (1 << i)] == pending
        assert buf.ready == sum(1 << digit for digit, lane in enumerate(buf.lanes) if len(lane) >= pack)
        snaps.append((view, tuple(pending)))
        return view

    save(0)
    for n, keys in enumerate(packets, 1):
        batch = tuple(zip(keys, range(row, row + len(keys))))
        row += len(batch)
        pending.extend(batch)
        expected = None
        if len(pending) >= degree*pack:
            for digit in range(degree):
                lane = [pair for pair in pending if pair[0] >> shift == digit]
                if len(lane) >= pack:
                    sent = tuple(lane[:pack])
                    pending = [pair for pair in pending if pair not in sent]
                    expected = (digit, sent)
                    break
        assert buf.receive(batch) == expected
        view = save(n)
        if n == 4 and (degree, pack) == (2, 2):
            q = arena.open(view, 0)
            assert ordered.verify(p, view.root, 0, q.boundary) == 1
            assert verify(p, view.root, 0, q) is None and pending == [(4, 2), (5, 3)]
            counts['genuine_latest_sent_while_other_rows_pending'] += 1
        if n == 1:
            assert verify(p, view.root, 0, arena.open(view, 0)) == 0
            counts['row_zero_hits'] += 1
    rejects(lambda: buf.receive(((allowed, row),)), counts)
    rejects(lambda: buf.receive(((0, row-1),)), counts)
    assert buf.capture(snaps[-1][0].routing.children) == snaps[-1][0]
    w = buf.work
    assert 0 < w['compactions'] and w['scanned_positions'] <= 4*w['arrivals']
    assert w['copied_survivors'] <= (degree*pack-1)*w['compactions']
    counts.update(w)

    selected = snaps[:6] + snaps[6::4]
    archived = arena.retain_roots(s.root for s, _ in selected)
    del buf, arena, snaps
    assert not archived.full_at
    other = ordered.Profile(p.capacity, 2 if pack == 1 else 1)
    for snap, live in selected:
        h = archived.headers[snap.root]
        for key in range(allowed):
            proof = archived.open(snap, key)
            assert verify(p, snap.root, key, proof) == latest(live, key)
            counts['detached_local_rank_proofs'] += 1
            wrong_mask = replace(proof.routing, active=proof.routing.active ^ 1)
            rejects(lambda: verify(p, snap.root, key, replace(proof, routing=wrong_mask)), counts)
            wrong_dir = replace(proof.routing, children=p.nil)
            rejects(lambda: verify(p, snap.root, key, replace(proof, routing=wrong_dir)), counts)
            rejects(lambda: verify(other, snap.root, key, proof), counts)
            if proof.boundary.openings:
                bad = replace(proof.boundary, openings=proof.boundary.openings[1:])
                rejects(lambda: verify(p, snap.root, key, replace(proof, boundary=bad)), counts)
            positions = [rank for rank in range(h.count) if key ==
                         archived.chunk_at(h, p.at(h, rank)//pack)[p.at(h, rank) % pack][0]]
            if len(positions) >= 2:
                earlier = archived.open_boundary(snap.root, positions[-2]+1)
                rejects(lambda: verify(p, snap.root, key, replace(proof, boundary=earlier)), counts)
                counts['authenticated_earlier_duplicate_rejections'] += 1


class RoutedTrace:
    """The directory pins here are local, the independently driven bottom oracle is plain."""

    def __init__(self, degree, bottom_height, pack, *, buffer_type=Buffer):
        self.degree, self.bottom, self.pack = degree, degree**bottom_height, pack
        self.buffer_type = buffer_type
        self.bits, self.height = degree.bit_length()-1, 0
        self.archive = Archive(ordered.Profile(2*degree*pack, pack))
        self.buffers, self.pins, self.bottom_values, self.source = {}, {}, {}, {}
        self.rows = self.slots = self.checked = 0
        self.peak_moves = self.peak_receives = self.peak_bottom = 0
        self.final = None

    def assignment(self, slot, row, watched):
        assert self.rows == row and 0 <= slot <= self.slots
        self.slots = max(self.slots, slot+1)
        while self.slots > self.bottom * self.degree**self.height:
            self.height += 1
        self.source[slot] = row
        self.rows += 1
        pairs = ((slot, row),)
        lo = visits = moves = bottom_recipients = 0
        for level in range(self.height, 0, -1):
            coord = lo, level
            shift = self.bottom.bit_length()-1 + self.bits*(level-1)
            if coord not in self.buffers:
                self.buffers[coord] = self.buffer_type(self.archive, (level << 32) | lo, lo, shift, self.degree)
            buf = self.buffers[coord]
            event = buf.receive(pairs)
            self.pins[coord] = buf.capture(self.archive.p.nil)
            visits += 1
            if event is None:
                break
            digit, pairs = event
            assert len(pairs) == self.pack
            lo += digit << shift
            moves += len(pairs)
        else:
            for key, value in pairs:
                assert lo <= key < lo+self.bottom and self.bottom_values.get(key, -1) < value
                self.bottom_values[key] = value
            bottom_recipients = 1
        assert visits <= self.height and moves <= self.height*self.pack
        self.peak_moves = max(self.peak_moves, moves)
        self.peak_receives = max(self.peak_receives, visits)
        self.peak_bottom = max(self.peak_bottom, bottom_recipients)
        if watched:
            assert self.final is None
            self.final = dict(moved_pairs=moves, upper_receives=visits, bottom_recipients=bottom_recipients)
        if watched or row % 67 == 0:
            keys = range(self.slots) if watched else {0, slot, self.slots-1, self.slots//2}
            for key in keys:
                assert self.read(key) == self.source.get(key)
                self.checked += 1

    def read(self, key):
        for level in range(self.height, 0, -1):
            span = self.bottom*self.degree**level
            snapshot = self.pins.get((key//span * span, level))
            if snapshot is not None:
                result = verify(self.archive.p, snapshot.root, key, self.archive.open(snapshot, key))
                if result is not None:
                    return result
        return self.bottom_values.get(key)

    def report(self, baseline):
        assert self.final is not None and self.height == baseline['upper_height']
        assert (self.slots, self.rows) == (baseline['slots'], baseline['source_rows'])
        assert self.final['moved_pairs'] < baseline['observed_all_fifo_moves'] and not self.archive.full_at
        work = sum((buf.work for buf in self.buffers.values()), Counter())
        assert work['scanned_positions'] <= 4*work['arrivals']
        return dict(broadcast=baseline, lanes_on_final=self.final, greatest_forwarded_on_any_row=self.peak_moves,
                    greatest_upper_receives=self.peak_receives, greatest_bottom_recipients=self.peak_bottom,
                    checked_slot_answers=self.checked, compactions=work['compactions'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', type=Path)
    args = parser.parse_args()
    counts = Counter()
    for degree, pack in ((2, 1), (2, 2), (4, 1), (4, 2), (8, 1)):
        local_profile(degree, pack, counts)
    profiles, broadcast_counts = [], Counter()
    for degree, bottom_height, height, pack in ((2, 2, 4, 1), (2, 2, 6, 2), (4, 2, 2, 1),
                                              (4, 2, 3, 2), (8, 1, 2, 1)):
        trace = RoutedTrace(degree, bottom_height, pack)
        baseline = check_profile(degree, bottom_height, height, pack, broadcast_counts,
                                 on_assignment=trace.assignment)
        profiles.append(trace.report(baseline))
    assert counts['genuine_latest_sent_while_other_rows_pending'] and counts['authenticated_earlier_duplicate_rejections']
    output = dict(passed=True, counts=dict(sorted(counts.items())), broadcast_counts=dict(broadcast_counts),
                  profiles=profiles, authenticated_local_historical_proofs=True, certified_entire_lane_tree=False,
                  finite_mixed_widths=True, timing_run=False, complete_sota_confirmed=False)
    encoded = json.dumps(output, indent=2, sort_keys=True)
    if args.json:
        args.json.write_text(encoded+'\n')
    print(encoded)


if __name__ == '__main__':
    main()
