#!/usr/bin/env python3
"""Check scheduled image paths against actual early producer/replay images.

The full engines and mutable witness trees are fixture oracles only. Replay
mode imports none of them and keeps only certified roots/control and one
bounded path frame. Initial state is genesis, not a trusted image fixture.
"""

import argparse
from copy import deepcopy
import importlib
import io
import json
from pathlib import Path
from random import Random
import subprocess
import sys

sys.dont_write_bytecode = True
import image_copy as I
import image_paths as P


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode() + b'\n'


class View:
    def __init__(self, stream, size):
        self.stream, self.left = stream, size

    def read(self, size):
        data = self.stream.read(min(size, self.left))
        self.left -= len(data)
        return data

    def readline(self, size):
        data = self.stream.readline(min(size, self.left))
        self.left -= len(data)
        return data


def verify(context, state, slot, policy, frames, claim, raw=None):
    data = b''.join(encode(x) for x in frames) if raw is None else raw
    reader = I.Reader(io.BytesIO(data), state.slots.rows + 1, I.reader_height(state))
    result = I.advance(context, state, slot, policy, reader, claim)
    assert reader.frames == result.paths <= 10
    assert result.levels <= 10 * result.max_path and result.max_path <= I.reader_height(state)
    return result, reader.max_bytes


def negative_cases(context, state, slot, policy, frames, claim, cases):
    def reject(name, altered, expected=claim, own=slot, raw=None, reason=None):
        if name in cases:
            return
        before = I.statement(state, None)
        try:
            verify(context, state, own, policy, altered, expected, raw)
        except ValueError as error:
            assert before == I.statement(state, None)
            if reason is not None:
                assert str(error) == reason, (name, str(error))
            cases[name] = str(error)
        else:
            raise AssertionError('accepted malformed image transition: ' + name)

    def change(name, at, mutation, reason=None):
        if name not in cases:
            altered = deepcopy(frames)
            mutation(altered[at])
            reject(name, altered, reason=reason)

    reject('missing_increment', frames[1:])
    reject('extra_frame', frames + frames[:1])
    if 'wrong_claim' not in cases:
        expected = deepcopy(claim)
        expected['state']['slots']['ref']['root'] = '0' * 64
        reject('wrong_claim', frames, expected)
    if state.slots.rows == 0:
        expected = deepcopy(claim)
        expected['state']['slots']['rows'] = True
        reject('boolean_claim_counter', frames, expected, reason='wrong image step claim')
    if claim['activation'] is not None:
        expected = deepcopy(claim)
        expected['activation']['allocation_boundary'] -= 1
        reject('wrong_activation_boundary', frames, expected, reason='wrong image step claim')
        expected['activation'] = None
        reject('omitted_activation', frames, expected, reason='wrong image step claim')
    reject('wrong_own_slot', frames, own=state.slots.slots + 1)
    reject('boolean_own_slot', frames, own=False)
    change('extra_frame_field', 0, lambda f: f.update(extra=1))
    change('boolean_tag_counter', 0, lambda f: f['tag'].__setitem__(1, False))
    change('wrong_phase', 0, lambda f: f['tag'].__setitem__(0, 'other'))
    if 'unterminated_frame' not in cases:
        reject('unterminated_frame', frames, raw=b''.join(encode(x) for x in frames).rstrip(b'\n'))
        reader = I.Reader(io.BytesIO(), state.slots.rows + 1, I.reader_height(state))
        reject('oversized_frame', frames, raw=b' ' * (reader.limit + 1) + b'\n')
    if len(frames) > 1:
        reject('reordered_frames', [frames[1], frames[0]] + frames[2:])
    for at, frame in enumerate(frames):
        phase, data = frame['tag'][0], frame['data']
        if data['siblings']:
            change('short_path', at, lambda f: f['data']['siblings'].pop())
            change('changed_sibling_digest', at,
                   lambda f: f['data']['siblings'][-1].__setitem__(1, '0' * 64))
        if phase == 'image-barrier':
            reject('omitted_barrier', frames[:at] + frames[at + 1:])
            change('wrong_barrier_slot', at, lambda f: f['tag'].__setitem__(-1, f['tag'][-1] + 1))
        if phase == 'image-copy':
            reject('omitted_copy', frames[:at] + frames[at + 1:])
            change('wrong_copy_slot', at, lambda f: f['tag'].__setitem__(-1, f['tag'][-1] + 1))
        if phase == 'slot-read' and data['value'] is not None:
            reject('omitted_slot_read', frames[:at] + frames[at + 1:])
            row, count = data['value']
            if row > count - 1:
                change('valid_changed_source_value', at,
                       lambda f: f['data']['value'].__setitem__(0, f['data']['value'][0] - 1),
                       'path does not match certified root')
            if frame['tag'][-1] == slot and len(data['siblings']) == len(frames[0]['data']['siblings']):
                change('stale_source_path', at,
                       lambda f: f.__setitem__('data', deepcopy(frames[0]['data'])),
                       'path does not match certified root')
        if phase == 'image-barrier' and data['value'] is not None:
            row, count = data['value']
            if row > count - 1:
                change('valid_changed_image_value', at,
                       lambda f: f['data']['value'].__setitem__(0, f['data']['value'][0] - 1),
                       'path does not match certified root')


def bridge(B, actual, replay, activation, count=3):
    """Use the newly certified image root/boundary in subsequent streamed batches."""
    import check as C
    import image_check as IC
    import stream_check as SC
    import streaming as S
    context = f'certified-image-{activation.at}-{activation.profile}'
    coins = IC.TrackedCoins.make(B, context, 917)
    replay_coins = B.Coins(context, False, B.D)
    engine = IC.clone(B, actual.engine, list(actual.archive), coins)
    reference = IC.clone(B, replay.engine, None, replay_coins, replay=True)
    certified, slots = activation.ref.root, actual.slots
    for batch in range(count):
        assert engine.base[1] == certified
        old = C.snapshot(engine.node, engine.archive)
        k, own = engine.k, []
        for i in range(engine.b):
            row = k + i
            if row % 4 == 0 and slots < engine.capacity:
                slot, slots = slots, slots + 1
            else:
                slot = row % slots
            own.append([slot, row])
            engine.append(slot, row)
            replay_coins.feed(coins.drain())
            reference.append(slot, row)
            replay_coins.finish_input()
        tape = engine._batch_tape
        expected = IC.finish_batch(B, engine)
        assert IC.finish_batch(B, reference) == expected
        reader = SC.RecordingReader(old, engine.node, engine.depth, actual=True)
        result = S.verify(engine.profile, k, certified, own, json.loads(json.dumps(tape)),
                          reader, expected, allocation_boundary=activation.allocation_boundary)
        stream = S.Reader(io.BytesIO(b''.join(encode(x) for x in reader.frames)), engine.profile, k)
        streamed = S.verify(engine.profile, k, certified, own, json.loads(json.dumps(tape)),
                            stream, expected, allocation_boundary=activation.allocation_boundary)
        assert streamed == result
        assert result.walk_tokens == tape['walks'].reads and result.seed_reads == tape['seeds'].reads
        certified = result.root
    return count


def replay_file(path, stop_after=None):
    states, policies = {}, {}
    rows = images = max_frame = 0
    partial = 0
    with path.open('rb') as stream:
        while line := stream.readline(65537):
            assert len(line) <= 65536 and line.endswith(b'\n')
            packet = json.loads(line)
            context = packet['context']
            if packet['kind'] == 'fixture':
                assert context not in states
                states[context] = I.State.genesis(context)
                profiles = {int(s): tuple(p) for s, p in packet['profiles'].items()}
                policies[context] = profiles.__getitem__
                continue
            assert packet['kind'] == 'step' and context in states
            state = states[context]
            # The bounded header supplies this role's own input and the
            # untrusted final claim. It cannot replace certified control state.
            assert packet['row'] == state.slots.rows
            reader = I.Reader(View(stream, packet['bytes']), state.slots.rows + 1, I.reader_height(state))
            result = I.advance(context, state, packet['own_slot'], policies[context], reader, packet['claim'])
            assert reader.stream.left == 0
            assert result.levels <= 10 * result.max_path and reader.frames == result.paths <= 10
            states[context] = result.state
            rows += 1
            images += result.activation is not None
            max_frame = max(max_frame, reader.max_bytes)
            if stop_after is not None and rows == stop_after:
                partial = int(result.state.image is not None)
                break
    assert not any(name in sys.modules for name in ('random_index', 'support', 'image_provider', 'image_check', 'stream_check'))
    return dict(rows=rows, images=images, max_frame_bytes=max_frame, partial_image_at_stop=partial,
                source_or_reference_imported=False, complete_state_started_at_genesis=True)


def generate(reference, output):
    # Load the local fixture helpers before the preserved reference directory,
    # which also has a script named check.py.
    import check
    import image_check
    import stream_check
    sys.path.insert(0, str(reference.resolve()))
    B = importlib.import_module('random_index')
    import image_provider as G
    configs = [dict(mode='mechanism', sigma=8, record_bits=256, b=b, r=2, cap=cap, encoding=encoding)
               for b, cap, encoding in [(2, 0, 'hash'), (3, 48, 'hash'), (4, 48, 'exact')]]
    configs.append(B.default_options())
    cases, stopped, retirement = {}, [], []
    stats = dict(fixtures=0, input_steps=0, activations=0, certified_followup_batches=0,
                 paths=0, path_levels=0, max_paths=0, max_levels=0, max_frame_bytes=0,
                 copy_positions=0, empty_copies=0, write_barriers=0, newly_allocated_barriers=0,
                 slot_capacity_growths=0, retained_image_nodes=0)
    original_retire = B.Engine.retire
    def tracked_retire(engine):
        retirement.append(dict(provider=engine.coins.provider, rows=engine.n, k=engine.k,
                               pending=engine.job is not None, ready=engine.ready is not None,
                               sealed=engine.sealed is not None, fresh=len(engine.fresh_time)))
        return original_retire(engine)
    B.Engine.retire = tracked_retire
    output.mkdir(parents=True, exist_ok=True)
    archive = []
    try:
        with (output / 'steps.bin').open('wb') as stream:
            for config_id, options in enumerate(configs):
                for pattern in ['new', 'hot', 'mixed', 'late-new']:
                    context = f'early-copy-{config_id}-{pattern}'
                    policy = lambda scale: B.parameters(scale, options)
                    profiles = {scale: list(policy(scale)) for scale in [4, 8, 16, 32, 64, 128, 256]}
                    stream.write(encode(dict(kind='fixture', context=context, profiles=profiles)))
                    producer, state = G.Producer(context, policy), I.State.genesis(context)
                    actual = B.Controller(context, True, options, Random(51), late_images=False)
                    replay = B.Controller(context, False, options, late_images=False)
                    values, rng = [], Random(147)
                    for row in range(385):
                        if not values or pattern == 'new' or (pattern == 'mixed' and row % 3 == 0) or (pattern == 'late-new' and row % 8 >= 5):
                            slot = len(values)
                        else:
                            slot = rng.randrange(len(values)) if pattern == 'mixed' else 0
                        frames, claim, transferred = producer.step(slot)
                        negative_cases(context, state, slot, policy, frames, claim, cases)
                        result, max_bytes = verify(context, state, slot, policy, frames, claim)
                        assert result.state == producer.state()
                        stats['slot_capacity_growths'] += result.state.slots.capacity != state.slots.capacity
                        for frame in frames:
                            stats['newly_allocated_barriers'] += frame['tag'][0] == 'image-barrier' and frame['data']['value'] is None
                        if slot == len(values):
                            values.append((row, 1))
                        else:
                            values[slot] = (row, values[slot][1] + 1)
                        actual.append(slot)
                        replay.coins.feed(actual.coins.drain())
                        replay.append(slot)
                        replay.coins.finish_input()
                        assert actual.checkpoint()['state'] == replay.checkpoint()['state']
                        assert actual.values == replay.values == values
                        assert producer.slots.nodes <= 2 * producer.slots.capacity - 1
                        state = result.state
                        if producer.image is not None:
                            tree, cursor = producer.image.tree, producer.image.cursor
                            assert tree.nodes <= 2 * tree.capacity - 1
                            # Full leaf reads below are ONLY an independent
                            # fixture invariant, never auditor state or work.
                            for at in range(3 * producer.image.scale // 2):
                                expected = list(values[at]) if at < min(cursor, len(values)) else None
                                assert tree.proof(at)['value'] == expected
                        if result.activation is not None:
                            activation = result.activation
                            assert actual.engine.k == actual.rows == activation.at
                            assert tuple(actual.engine.profile) == activation.profile
                            assert actual.engine.base[1] == replay.engine.base[1] == activation.ref.root
                            assert activation.ref.count == activation.allocation_boundary == actual.rows
                            assert transferred is not None and transferred.ref == activation.ref
                            archive.append(transferred)
                            stats['retained_image_nodes'] += transferred.nodes
                            stats['activations'] += 1
                            stats['certified_followup_batches'] += bridge(B, actual, replay, activation)
                        else:
                            assert transferred is None
                        if state.image is not None and state.slots.rows in (state.image.scale, state.image.deadline - 1):
                            stopped.append(dict(context=context, rows=state.slots.rows,
                                                cursor=state.image.cursor, deadline=state.image.deadline,
                                                activation_emitted=False))
                        data = b''.join(encode(x) for x in frames)
                        stream.write(encode(dict(kind='step', context=context, row=row, own_slot=slot,
                                                 bytes=len(data), claim=claim)))
                        stream.write(data)
                        stats['input_steps'] += 1
                        stats['paths'] += result.paths
                        stats['path_levels'] += result.levels
                        stats['max_paths'] = max(stats['max_paths'], result.paths)
                        stats['max_levels'] = max(stats['max_levels'], result.levels)
                        stats['max_frame_bytes'] = max(stats['max_frame_bytes'], max_bytes)
                        stats['copy_positions'] += result.copies
                        stats['empty_copies'] += result.empty_copies
                        stats['write_barriers'] += result.barriers
                    stats['fixtures'] += 1
    finally:
        B.Engine.retire = original_retire
    assert stats['newly_allocated_barriers'] and stats['activations'] == 112
    assert stats['max_paths'] <= 10 and len(cases) == 24
    assert stats['retained_image_nodes'] <= 16 * stats['input_steps']
    detached = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--replay', str(output / 'steps.bin')],
                              check=True, capture_output=True, text=True)
    detached_result = json.loads(detached.stdout)
    assert detached_result['rows'] == stats['input_steps'] and detached_result['images'] == stats['activations']
    stop_results = []
    for at in [4, 5, 11, 383]:
        result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--replay', str(output / 'steps.bin'),
                                 '--stop-after', str(at)], check=True, capture_output=True, text=True)
        stopped_result = json.loads(result.stdout)
        assert stopped_result['rows'] == at and stopped_result['partial_image_at_stop'] == 1
        stop_results.append(stopped_result)
    result = dict(**stats, negative_cases=cases, detached=detached_result, stopped_replays=stop_results,
                  stop_prefix_count=len(stopped), retirement_states=retirement,
                  raw_key_derivation_executed=False, full_refresh_tick_scheduler_executed=False,
                  serving_tree_handoff_executed=False, timing_claim=False)
    (output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    (output / 'stop-prefixes.json').write_text(json.dumps(stopped, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'retirement_states'}, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--replay', type=Path)
    parser.add_argument('--stop-after', type=int)
    args = parser.parse_args()
    if args.replay is not None:
        print(json.dumps(replay_file(args.replay, args.stop_after), sort_keys=True))
    else:
        assert args.reference is not None and args.output is not None
        generate(args.reference, args.output)


if __name__ == '__main__':
    main()
