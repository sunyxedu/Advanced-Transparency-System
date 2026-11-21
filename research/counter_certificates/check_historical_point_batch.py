"""Joint old/fresh proofs must derive the serial root including hidden intra-batch versions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_historical_point_vector import reject
from check_static_rsa_vector import read
import external_prefix_caps as caps
import historical_point_batch as joint
from historical_point_vector import Archive, Suite


def check(group):
    s = Suite(b'joint point fixture', 4, 3, group, prime_bits=64)
    archive = Archive(s)
    rng = Random(61039)
    rows = []
    old_points = []
    wire = serial_wire = 0
    for j, (old_count, append_count) in enumerate(((0,0),(0,1),(1,4),(2,14),(3,1),(0,14),(17,16),(12,0),(0,0))):
        old = archive.pin
        highwater = len(rows)
        retire = sorted(rng.sample(range(highwater), old_count))
        indices = retire + list(range(highwater, highwater+append_count))
        changes = []
        for index in indices:
            before = rows[index] if index < highwater else s.defaults[0].root
            after = sha256(bytes([j, index])).digest()
            changes.append((index, before, after, 2 if index >= highwater and index % 3 == 0 else 1))
        calculated, packet = joint.prove(archive, old, highwater, changes)
        assert joint.verify(s, old, highwater, changes, packet) == calculated
        for index, before, after, weight in reversed(changes):
            if weight == 2:
                intermediate = sha256(b'intermediate' + after).digest()
                serial_wire += len(archive.write(index, before, intermediate))
                before = intermediate
            serial_wire += len(archive.write(index, before, after))
        assert archive.pin == calculated
        for index, _, after, _ in changes:
            if index >= highwater:
                rows.append(after)
            else:
                rows[index] = after
        bad = caps.decode(packet)
        bad[1].append(False)
        reject(lambda: joint.verify(s, old, highwater, changes, caps.encode(bad)))
        old_points.append((old, highwater, changes, packet, calculated))
        wire += len(packet)
    for old, highwater, changes, packet, expected in old_points:
        assert joint.prove(archive, old, highwater, changes) == (expected, packet)
    old, highwater, changes, packet, expected = old_points[-2]
    changed = list(changes)
    index, before, after, weight = changed[0]
    changed[0] = (index, sha256(b'wrong old value').digest(), after, weight)
    reject(lambda: joint.verify(s, old, highwater, changed, packet))
    return dict(batches=len(old_points), point_edits=archive.pin.version, joint_bytes=wire, serial_bytes=serial_wire)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(dict(hash=check(None), rsa=check(read(args.parameters)))))
