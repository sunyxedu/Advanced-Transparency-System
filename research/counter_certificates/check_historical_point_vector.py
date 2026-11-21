"""Verify full and partial pages, historic heads, and the exact source update receipts."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_static_rsa_vector import read
import external_prefix_caps as caps
from historical_point_vector import Archive, Pin, PreparedPage, Suite


def reject(operation):
    try:
        operation()
    except ValueError:
        return
    raise AssertionError('incorrect point evidence accepted')


def check(group):
    suite = Suite(b'historical test', 4, 2, group, prime_bits=64)
    archive = Archive(suite)
    empty = suite.defaults[0].root
    values = [empty] * 16
    heads = [(archive.pin, values.copy())]
    edits = (0, 1, 2, 3, 4, 0, 4, 7, 2, 15, 8, 8, 14, 9, 10, 11, 12)
    checked = 0
    for i, slot in enumerate(edits):
        old = archive.pin
        value = sha256(bytes([i])).digest()
        packet = archive.write(slot, values[slot], value)
        assert suite.evaluate(old, slot, values[slot], packet, value) == archive.pin
        reject(lambda: archive.write(slot, values[slot], value))
        values[slot] = value
        heads.append((archive.pin, values.copy()))
        # A direct full vector rebuild uses independent page boundaries and original local counters.
        children = []
        for page in range(4):
            rows = [Pin(0, v) for v in values[4*page:4*page+4]]
            count = sum(index // 4 == page for index in edits[:i+1])
            children.append(Pin(count, PreparedPage(suite, 1, rows).root))
        assert archive.pin == Pin(i+1, PreparedPage(suite, 2, children).root)
    for pin, contents in heads:
        for slot, expected in enumerate(contents):
            value, proof = archive.open(pin, slot)
            assert value == expected and suite.evaluate(pin, slot, value, proof) == pin
            checked += 1
    value, proof = archive.open(archive.pin, 8)
    reject(lambda: suite.evaluate(archive.pin, 9, value, proof))
    reject(lambda: suite.evaluate(heads[2][0], 8, value, proof))
    malformed = caps.decode(proof)
    malformed[0][0] += 1
    reject(lambda: suite.evaluate(archive.pin, 8, value, caps.encode(malformed)))
    before = archive.pin
    with_error = dict((k, len(v.changes)) for k, v in archive.pages.items())
    try:
        with archive.transaction():
            archive.write(8, value, empty)
            archive.write(8, value, empty)
    except ValueError:
        pass
    else:
        raise AssertionError('failed transaction unexpectedly committed')
    assert archive.pin == before and archive.open(before, 8) == (value, proof)
    assert with_error == {k: len(v.changes) for k, v in archive.pages.items()}
    return dict(edits=len(edits), original_memberships=checked, local_changes=sum(len(p.changes) for p in archive.pages.values()),
                cached_pages=sum(len(p.snapshots)-1 for p in archive.pages.values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(dict(hash=check(None), signed_rsa=check(read(args.parameters)))))
