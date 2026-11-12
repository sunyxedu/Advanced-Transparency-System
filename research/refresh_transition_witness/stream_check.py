#!/usr/bin/env python3
"""Check two-phase streams against full-batch and actual-image oracles."""

import argparse
from copy import deepcopy
import importlib
import io
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
import check as C
import image_check as I
import streaming as S
import transition as T


def encode(frame):
    return json.dumps(frame, separators=(',', ':')).encode() + b'\n'


class FullOracle(T.Transition):
    def parse(self, *args):
        node = super().parse(*args)
        if node.lo == 0 and node.span == 1 << self.height:
            self.top = node
        return node


class RecordingReader:
    """Untrusted fixture producer; its full maps are not verifier storage."""

    def __init__(self, old, new, height, actual=False):
        self.old, self.new, self.frames = {}, {}, []
        def before(frame, lo, span):
            self.old[lo, span] = frame
            if frame['kind'] == 'node':
                for j, lane in enumerate(frame['lanes']):
                    before(lane['next'], lo + j * span // 2, span // 2)
        def after(node):
            if node is None:
                return
            self.new[node.lo, node.span] = node
            for lane in node.lanes:
                after(lane['child'] if actual else lane.child)
        before(old, 0, 1 << height)
        after(new)
        self.actual = actual

    def take(self, tag):
        phase, lo, span, *rest = tag
        if phase == 'body':
            old = self.old[lo, span]
            if old['kind'] == 'leaf':
                data = dict(kind='leaf', row=old['row'])
            else:
                assert old['kind'] == 'node'
                data = dict(kind='node', components=[x['component'] for x in old['lanes']])
        elif phase == 'receive':
            lane = self.old[lo, span]['lanes'][rest[0]]
            data = dict(time=lane['time'], order=lane['order'])
        else:
            assert phase == 'capture'
            lane = self.new[lo, span].lanes[rest[0]]
            values = [entry.pair() for entry in lane['ordered']] if self.actual else lane.ordered
            data = [list(x) for x in values]
        frame = json.loads(encode(dict(tag=tag, data=data)))
        self.frames.append(frame)
        return frame['data']

    def finish(self):
        pass


def run(packet, reader):
    return S.verify(packet['profile'], packet['k'], packet['old_root'], packet['own_rows'],
                    packet['tape'], reader, packet['new_root'],
                    allocation_boundary=packet.get('allocation_boundary', 0))


def check_wire(packet, frames):
    reader = S.Reader(io.BytesIO(b''.join(encode(x) for x in frames)), packet['profile'], packet['k'])
    result = run(packet, reader)
    assert result.frames == reader.frames and result.frames <= 5 * result.captures
    assert result.metadata_nodes <= 2 * result.captures + 1
    assert result.max_buffer_rows <= 3 * packet['profile'][1]
    return result, reader.max_bytes


def reject(packet, frames, name, raw=None):
    frozen = encode(packet)
    data = raw if raw is not None else b''.join(encode(x) for x in frames)
    try:
        run(packet, S.Reader(io.BytesIO(data), packet['profile'], packet['k']))
    except ValueError as error:
        assert encode(packet) == frozen
        return dict(case=name, reason=str(error))
    raise AssertionError('accepted malformed stream: ' + name)


def negatives(packet, frames, cases):
    def attempt(name, change):
        if name in cases:
            return
        bad, altered = deepcopy(packet), deepcopy(frames)
        change(bad, altered)
        cases[name] = reject(bad, altered, name)
    if frames:
        attempt('missing_frame', lambda p, f: f.pop())
        attempt('extra_frame', lambda p, f: f.append(deepcopy(f[-1])))
        attempt('wrong_phase', lambda p, f: f[0]['tag'].__setitem__(0, 'other'))
        attempt('wrong_interval', lambda p, f: f[0]['tag'].__setitem__(1, f[0]['tag'][1] + 1))
        attempt('extra_frame_field', lambda p, f: f[0].__setitem__('extra', 1))
        attempt('wrong_claim', lambda p, f: p.__setitem__('new_root', '0' * 64))
        attempt('wrong_old_root', lambda p, f: p.__setitem__('old_root', '0' * 64))
        attempt('wrong_own_rows', lambda p, f: p['own_rows'][0].__setitem__(0, p['own_rows'][0][0] ^ 1))
        attempt('short_tape', lambda p, f: p['tape']['walks'].pop())
        attempt('invalid_allocation_boundary', lambda p, f: p.__setitem__('allocation_boundary', p['k'] + 1))
        if packet['k']:
            attempt('stale_genuine_root', lambda p, f: p.__setitem__('old_root',
                    T.digest('empty', p['profile'], 0, 1 << p['profile'][2])))
        if packet['profile'][9] == 'hash':
            attempt('changed_valid_consumed_seeds', lambda p, f: p['tape'].__setitem__(
                    'seeds', [seed ^ 2 for seed in p['tape']['seeds']]))
        if 'oversized_frame' not in cases:
            limit = S.Reader(io.BytesIO(), packet['profile'], packet['k']).limit
            cases['oversized_frame'] = reject(packet, [], 'oversized_frame', b' ' * (limit + 1) + b'\n')
            cases['unterminated_frame'] = reject(packet, [], 'unterminated_frame', encode(frames[0])[:-1])
    if len(frames) > 1:
        def reorder(p, f):
            f[0], f[1] = f[1], f[0]
        attempt('reordered_frames', reorder)
    for i, frame in enumerate(frames):
        if frame['tag'][0] == 'body' and frame['data']['kind'] == 'node':
            attempt('wrong_authenticated_body', lambda p, f: f[i]['data']['components'][0].__setitem__(3, '0' * 64))
        if frame['tag'][0] == 'receive':
            attempt('wrong_receive_row', lambda p, f: f[i]['data']['time'][0].__setitem__(1, p['k']))
            if frame['tag'][2] > 2:
                def changed_receive(p, f):
                    _, lo, span, lane = f[i]['tag']
                    lo, span = lo + lane * span // 2, span // 2
                    data = f[i]['data']
                    data['time'][0][0] = lo + (data['time'][0][0] - lo + 1) % span
                    data['order'] = sorted(range(len(data['time'])), key=lambda at: data['time'][at])
                attempt('receive_hash_binding', changed_receive)
            if len(frame['data']['order']) > 1:
                attempt('duplicate_permutation', lambda p, f: f[i]['data']['order'].__setitem__(1, f[i]['data']['order'][0]))
                attempt('unsorted_permutation', lambda p, f: f[i]['data']['order'].reverse())
        if frame['tag'][0] == 'capture':
            attempt('wrong_capture_reread', lambda p, f: f[i]['data'][0].__setitem__(1, p['k'] + p['profile'][1]))
            attempt('boolean_row', lambda p, f: f[i]['data'][0].__setitem__(1, True))
            _, lo, span, lane = frame['tag']
            end = lo + (lane + 1) * span // 2
            if frame['data'][-1][0] + 1 < end:
                attempt('capture_hash_binding', lambda p, f: f[i]['data'][-1].__setitem__(
                        0, f[i]['data'][-1][0] + 1))
    if packet.get('allocation_boundary') and 'omitted_trusted_boundary' not in cases:
        bad = deepcopy(packet)
        bad['allocation_boundary'] = 0
        try:
            check_wire(bad, frames)
        except ValueError:
            cases['omitted_trusted_boundary'] = reject(bad, frames, 'omitted_trusted_boundary')


class BoundedFile:
    """View exactly one framed witness body without buffering its contents."""

    def __init__(self, source, size):
        self.source, self.left = source, size

    def readline(self, limit):
        data = self.source.readline(min(limit, self.left))
        self.left -= len(data)
        return data

    def read(self, limit):
        data = self.source.read(min(limit, self.left))
        self.left -= len(data)
        return data


def detached(path):
    def forbidden(*args, **kwargs):
        raise AssertionError('full-batch verifier is forbidden in detached stream mode')
    for method in ['run', 'parse', 'receive', 'access']:
        setattr(T.Transition, method, forbidden)
    count, current, profile, root, k, boundary = 0, None, None, None, None, None
    with path.open('rb') as source:
        while header := source.readline():
            packet = json.loads(header)
            if current != packet['fixture']:
                current, profile = packet['fixture'], packet['profile']
                root, k, boundary = packet['old_root'], packet['k'], packet.get('allocation_boundary', 0)
            assert (profile, root, k, boundary) == (packet['profile'], packet['old_root'], packet['k'],
                                                   packet.get('allocation_boundary', 0))
            view = BoundedFile(source, packet['frame_bytes'])
            reader = S.Reader(view, profile, k)
            assert 0 <= packet['frame_bytes'] <= 5 * (profile[2] + profile[5] + 1) * reader.limit
            result = S.verify(profile, k, root, packet['own_rows'], packet['tape'], reader,
                              packet['new_root'], allocation_boundary=boundary)
            assert not view.left and result.__dict__ == packet['expected']
            root, k, count = result.root, k + profile[1], count + 1
    assert 'random_index' not in sys.modules and 'support' not in sys.modules
    return dict(batches=count, reference_imported=False, full_batch_verifier_disabled=True,
                retained_current_tree=False, retained_source_rows=False,
                image_activation_certification=False, witness_buffering='one bounded frame')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--fixed-packets', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-stream', type=Path)
    args = parser.parse_args()
    if args.verify_stream:
        print(json.dumps(detached(args.verify_stream), sort_keys=True))
        return
    if args.reference is None or args.fixed_packets is None or args.output is None:
        parser.error('supply reference, fixed-packets and output')
    args.output.mkdir(parents=True, exist_ok=True)
    packets_path = args.output / 'streams.bin'
    cases, count, frames_count, max_bytes, max_nodes, max_rows = {}, 0, 0, 0, 0, 0
    equivalence = dict(unused_seed_padding=0, exact_mode_seeds=0)

    def check_one(packet, old, new, full, stream, actual=False):
        nonlocal count, frames_count, max_bytes, max_nodes, max_rows
        recording = RecordingReader(old, new, packet['profile'][2], actual)
        result = run(packet, recording)
        for key in ['root', 'old_opened', 'captures', 'walk_tokens', 'continued_edges', 'seed_reads', 'cap_hit']:
            assert getattr(result, key) == getattr(full, key), (packet['fixture'], key)
        checked, largest = check_wire(packet, recording.frames)
        assert checked == result
        same = deepcopy(packet)
        if result.seed_reads < len(same['tape']['seeds']):
            same['tape']['seeds'][-1] ^= 2
            assert check_wire(same, recording.frames)[0] == result
            equivalence['unused_seed_padding'] += 1
        if packet['profile'][9] == 'exact':
            same['tape']['seeds'] = [seed ^ 2 for seed in packet['tape']['seeds']]
            assert check_wire(same, recording.frames)[0] == result
            equivalence['exact_mode_seeds'] += 1
        negatives(packet, recording.frames, cases)
        body = b''.join(encode(f) for f in recording.frames)
        header = {k: v for k, v in packet.items() if k != 'witness'}
        header.update(frame_bytes=len(body), expected=result.__dict__)
        stream.write(encode(header))
        stream.write(body)
        count += 1
        frames_count += result.frames
        max_bytes = max(max_bytes, largest)
        max_nodes = max(max_nodes, result.metadata_nodes)
        max_rows = max(max_rows, result.max_buffer_rows)

    with packets_path.open('wb') as stream:
        with args.fixed_packets.open() as source:
            for line in source:
                packet = json.loads(line)
                oracle = FullOracle(packet['profile'], packet['k'])
                full = oracle.run(packet['old_root'], packet['own_rows'], packet['tape'], packet['witness'])
                assert full.root == packet['new_root']
                check_one(packet, packet['witness'], oracle.top, full, stream)
        fixed_count = count
        sys.path.insert(0, str(args.reference.resolve()))
        B = importlib.import_module('random_index')
        for packet, old, new, _ in I.fixtures(B):
            full = I.check_packet(packet)
            check_one(packet, old, new, full, stream, actual=True)
    required = {'missing_frame', 'extra_frame', 'wrong_phase', 'wrong_interval', 'extra_frame_field',
                'wrong_claim', 'wrong_old_root', 'wrong_own_rows', 'short_tape', 'invalid_allocation_boundary',
                'oversized_frame', 'unterminated_frame', 'reordered_frames', 'wrong_authenticated_body',
                'wrong_receive_row', 'duplicate_permutation', 'unsorted_permutation', 'wrong_capture_reread',
                'boolean_row', 'omitted_trusted_boundary', 'stale_genuine_root',
                'changed_valid_consumed_seeds', 'receive_hash_binding', 'capture_hash_binding'}
    assert set(cases) == required, required - set(cases)
    assert cases['receive_hash_binding']['reason'] == 'old buffer does not match root'
    assert cases['capture_hash_binding']['reason'] == 'capture buffer does not match derived root'
    result = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()), '--verify-stream',
                             str(packets_path.resolve())], text=True, capture_output=True, check=True)
    independent = json.loads(result.stdout)
    assert independent['batches'] == count == 2640 and fixed_count == 1920
    report = dict(scope='bounded-frame batch relation with trusted initial image states',
                  fixed_profile_batches=fixed_count, post_image_batches=count - fixed_count,
                  frames=frames_count, largest_frame_bytes=max_bytes, peak_metadata_nodes=max_nodes,
                  peak_rows_in_one_buffer=max_rows, malformed_cases=list(cases.values()),
                  unchanged_index_equivalence_checks=equivalence,
                  detached=independent, timing_claim=False, per_tick_scheduler_executed=False,
                  full_raw_adapter_executed=False, image_copy_certification_executed=False)
    (args.output / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: v for k, v in report.items() if k != 'malformed_cases'} | {'negative_cases': len(cases)}, sort_keys=True))


if __name__ == '__main__':
    main()
