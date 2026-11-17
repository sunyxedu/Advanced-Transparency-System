"""Audit per-admission tracing, re-emission and cold pins during retirement."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random

import paced_cached_index as paced
import retained_cached_index as kept


def graph(store, roots):
    seen, todo = set(), list(roots)
    while todo:
        hashed = todo.pop()
        if hashed == store.p.nil or hashed in seen:
            continue
        seen.add(hashed)
        # The old stop-the-world traversal expands selected children in the
        # upper header, independently of the new directory cursor.
        todo.extend(store.children(store.get(hashed)))
    return seen


class Observed(paced.Store):
    def start_phase(self, roots):
        self.cut = graph(self, roots)
        self.after_cut = set()
        super().start_phase(roots)

    def add(self, tag, body, hashed):
        super().add(tag, body, hashed)
        if self.mode != 'idle' and tag != b'selective-radix-checkpoint-v1':
            self.after_cut.add(hashed)

    def advance(self, limit):
        spent = super().advance(limit)
        if self.mode == 'idle':
            assert set(self.young) == self.cut | self.after_cut
            assert self.audit_coordinate_objects() == len(self.young_entries)
            self.work['exact_completed_unions'] += 1
        return spent


class Writer(paced.Writer):
    store_type = Observed


def sample_cut(writer):
    r = writer.retention
    assert writer.objects.mode == 'idle'
    r.start_bound, r.since_start = r.previous_budget, 0
    r._start(True)


def reemit_checks(counts):
    p = paced.Profile(sha256(b'paced-cursor').digest(), 4, 2, 3)
    writer = Writer(p)
    for slot in tuple(range(25)) + tuple(range(25))*2:
        writer.append(slot)
    arena, pin = writer.objects, writer.pin
    archive = paced.Archive(p, arena, ())
    proof = archive.prove(pin, 24)
    root = pin.root.root
    leaf = (9001).to_bytes(p.word_bytes, 'big')
    dead = p.block.hash(b'L', leaf)
    arena.add(kept.BLOCK+b'L', leaf, dead)
    sample_cut(writer)
    assert dead not in arena.cut and dead in arena.frozen and root in arena.cut
    arena.add(kept.BLOCK+b'L', leaf, dead)
    current = arena.frozen[root]
    arena.add(current.tag, current.body, root)
    assert set(arena.young) == {dead, root}
    # Make sure being emitted again does not suppress the old root's trace.
    while arena.mode != 'idle':
        before = arena.work.copy()
        assert arena.advance(1) == 1
        assert sum(arena.work[k]-before[k] for k in ('trace_pop','directory_digit','retire_cell')) <= 1
        counts['isolated_collector_steps'] += 1
        if arena.mode == 'sweep' and not counts['reader_ignores_old_during_sweep']:
            assert archive.prove(pin, 24) == proof and arena.cut <= set(arena.young)
            counts['reader_ignores_old_during_sweep'] += 1
    assert arena.get(dead).body == leaf and set(arena.young) == arena.cut | {dead}
    assert arena.work['directory_digit'] >= p.b and arena.work['old_bodies_reemitted'] >= 2
    # The next cut does not retain the injected dead scalar.
    sample_cut(writer)
    while arena.mode != 'idle':
        arena.advance(64)
    assert dead not in arena.young
    assert paced.verify(p, pin, 24, archive.prove(pin, 24)) == (True, 74)
    counts['fresh_and_unreferenced_old_name_cases'] += 2


def interleaved_growth(counts):
    p = paced.Profile(sha256(b'late-promotion').digest(), 4, 2, 2)
    writer, auditor = Writer(p), paced.Auditor(p)
    for key in range(16):
        assert auditor.advance(key, writer.append(key))
    pin = writer.pin
    writer.retention.install(pin)
    arena, archive = writer.objects, paced.Archive(p, writer.objects, ())
    sample_cut(writer)
    for key in range(16, 74):
        # Deliberately advance the scan one step per real update. This
        # exercises the barrier across two root promotions, independently
        # of the production rate that normally finishes marking sooner.
        packet = kept.wide.Writer.append(writer, key)
        assert auditor.advance(key, packet) and arena.mode == 'mark'
        arena.advance(1)
        assert graph(arena, [writer.pin.root.root, pin.root.root]) <= arena.cut | arena.after_cut
        counts['updates_through_incomplete_mark'] += 1
    assert writer.pin.height == pin.height + 2
    while arena.mode == 'mark':
        arena.advance(1)
    assert arena.mode == 'sweep' and arena.frozen
    for key in range(16):
        packet = kept.wide.Writer.append(writer, key)
        assert auditor.advance(key, packet)
        assert paced.verify(p, pin, key, archive.prove(pin, key)) == (True, key)
        assert paced.verify(p, writer.pin, key, archive.prove(writer.pin, key)) == (True, 74+key)
        assert arena.mode == 'sweep'
        arena.advance(1)
        counts['updates_with_old_reader_disabled'] += 1
    while arena.mode != 'idle':
        arena.advance(16)


def exercise(degree, pack, cut, counts):
    p = paced.Profile(sha256(b'paced-index').digest(), degree, pack, cut)
    writer, plain, auditor = Writer(p), kept.Writer(p), paced.Auditor(p)
    archive, other = paced.Archive(p, writer.objects, ()), kept.Archive(p, plain.objects, ())
    r, arena = writer.retention, writer.objects
    rng, image, anchors = Random(3713+pack+degree), [], {}
    modes = set()
    for step in range(380):
        slot = len(image) if step < 96 and step % 2 == 0 else rng.randrange(len(image))
        if step in (14, 91, 177, 315) and arena.mode == 'idle':
            sample_cut(writer)
        packet = writer.append(slot)
        assert plain.append(slot) == packet and auditor.advance(slot, packet)
        counts['identical_updates_independently_verified'] += 1
        assert r.last_spent <= r.last_allowance
        counts['bounded_online_slices'] += 1
        if slot == len(image):
            image.append(step)
        else:
            image[slot] = step
        if step < 8 or step % 13 == 3:
            r.install(writer.pin)
            plain.retention.install(plain.pin)
            anchors[writer.rows.bit_length()-1] = writer.pin, tuple(image)
            assert not r.last_spent and not r.last_allowance
            counts['zero_work_anchor_replacements'] += 1
        pins = [(writer.pin, image), *anchors.values()]
        modes.add(arena.mode)
        if arena.mode != 'idle':
            live = graph(arena, [pin.root.root for pin, _ in pins])
            assert live <= arena.cut | arena.after_cut
            assert live <= (set(arena.young) if arena.mode == 'sweep' else set(arena.young) | set(arena.frozen))
            counts['post_cut_closure_checks'] += 1
        for pin, expected in (pins[0], pins[1+rng.randrange(len(anchors))]):
            key = rng.randrange(len(expected)+1)
            proof = archive.prove(pin, key)
            assert proof == other.prove(pin, key)
            assert paced.verify(p, pin, key, proof) == (True, expected[key] if key < len(expected) else None)
            counts['publicly_identical_cold_proofs'] += 1
        assert len(arena.young)+len(arena.frozen) <= 5*r.previous_budget
    final = writer.detach()
    assert arena.mode == 'idle' and not arena.frozen and not arena.frozen_entries
    assert set(arena.young) == graph(arena,[pin.root.root for pin, _ in anchors.values()])
    for pin, expected in anchors.values():
        for key in range(len(expected)+1):
            assert paced.verify(p, pin, key, final.prove(pin, key)) == (
                True, expected[key] if key < len(expected) else None)
            counts['detached_anchor_openings'] += 1
    assert arena.work['exact_completed_unions'] >= 3
    return dict(degree=degree, packing=pack, cut=cut, modes=sorted(modes), arena_work=dict(arena.work))


def automatic(counts):
    p = paced.Profile(sha256(b'paced-automatic').digest(), 2, 1, 1)
    writer = Writer(p)
    writer.append(0)
    writer.retention.install(writer.pin)
    first = writer.pin
    archive = paced.Archive(p, writer.objects, ())
    for _ in range(5600):
        writer.append(0)
        r = writer.retention
        assert r.last_spent <= r.last_allowance
        assert len(writer.objects.young)+len(writer.objects.frozen) <= 5*r.previous_budget
    assert r.work['online_starts'] >= 2 and r.work['online_completions'] >= 2
    assert not r.work['offline_steps']
    assert paced.verify(p, first, 0, archive.prove(first, 0)) == (True, 0)
    assert paced.verify(p, writer.pin, 0, archive.prove(writer.pin, 0)) == (True, 5600)
    counts['automatically_scheduled_rows'] += writer.rows
    return dict(r.work)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    counts = Counter()
    reemit_checks(counts)
    interleaved_growth(counts)
    profiles = [exercise(*x,counts) for x in ((2,1,1),(4,2,3),(8,1,3))]
    auto = automatic(counts)
    assert counts['post_cut_closure_checks'] > 0
    result = dict(passed=True, counts=dict(counts), automatic=auto, profiles=profiles,
                  complete_sota_confirmed=False, timing_run=False, bounded_collector_steps=True,
                  production_allocator_timing=False)
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True,counts=dict(counts),automatic=auto)))


if __name__ == '__main__':
    main()
