"""Release and verify existing and absent point values without access to later changes."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_historical_point_vector import reject
from check_static_rsa_vector import read
import external_prefix_caps as caps
from historical_point_vector import Archive as Points, Suite
from online_page_membership import Archive, ProofSuite


def check(group):
    s = Suite(b'page archive clock', 4, 2, group, prime_bits=64)
    points = Points(s)
    reader = ProofSuite(s, challenge_bits=64)
    published = Archive(points, reader)
    published.advance()
    empty = s.defaults[0].root
    current = [empty] * 16
    states = [(points.pin, current.copy())]
    stored = []
    epochs = 0
    edits = [(0, bytes(32)), (4, bytes(32)), (0, empty), (0, bytes(32)), (0, bytes(32)),
             (15, bytes(32)), (3, bytes(32)), (5, sha256(b'five').digest()), (8, bytes(32))]
    for pos, value in edits:
        points.write(pos, current[pos], value)
        current[pos] = value
        reject(lambda: published.open(points.pin, pos))
        published.advance()
        states.append((points.pin, current.copy()))
        target, packet = published.open(points.pin, pos)
        reader.verify(points.pin, pos, target, packet)
        stored.append((points.pin, pos, target, packet))
        # All complete windows remain frozen. Only the trailing window can be replaced.
        sealed = sum(e.stop - e.start == s.radix for page in published.pages.values() for e in page)
        assert sealed >= epochs
        epochs = sealed
    histories = 0
    for pin, values in states:
        for pos, want in enumerate(values):
            actual, packet = published.open(pin, pos)
            assert actual == want
            reader.verify(pin, pos, want, packet)
            histories += 1
    for pin, pos, value, packet in stored:
        reader.verify(pin, pos, value, packet)
    pin, pos, value, packet = stored[-1]
    reject(lambda: reader.verify(pin, pos, sha256(value).digest(), packet))
    changed = caps.decode(packet)
    changed[1][0][0] += 1
    reject(lambda: reader.verify(pin, pos, value, caps.encode(changed)))
    before = published.jobs
    published.advance()
    assert published.jobs == before
    try:
        with points.transaction():
            points.write(1, empty, bytes(32))
            published.advance()
    except ValueError:
        pass
    else:
        raise AssertionError('indexed an uncommitted point operation')
    published.advance()
    assert points.pin == pin and published.head == pin
    return dict(historic_openings=histories, immediate_receipts=len(stored), frozen_epochs=epochs,
                compiled_jobs=published.jobs, compiled_local_versions=published.compiled_versions)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(read(args.parameters))))
