"""Verify native, batch and epoch point reads with detached, public-only source verifiers."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import clocked_crt_batch
import clocked_crt_vector
from clocked_crt_openings import ProofSuite
from check_historical_point_vector import reject
from check_static_rsa_vector import read
from crt_epoch_registry import PublicSchedule, Registry
from crt_fixed_basis import Table
import fixed_crt_batch
import fixed_crt_vector
from online_page_membership import Archive as Historic


def check(registry, fixed):
    native = fixed_crt_vector if fixed else clocked_crt_vector
    batch = fixed_crt_batch if fixed else clocked_crt_batch
    suite = native.Suite(b'complete original vector', 2, Table(registry) if fixed else registry)
    source = suite.detached()
    voter = ProofSuite(source)
    archive = native.Archive(suite)
    cache = Historic(archive, ProofSuite(suite))
    empty = suite.defaults[0].root
    rows = [empty] * suite.capacity
    highwater = 0
    heads = [(archive.pin, rows.copy())]
    scopes = ([(0, 0), (1, 1)], [(0, 2), (2, 3)], [(1, 4), (3, 5)], [(0, 6)])
    counts = []
    for updates in scopes:
        old = archive.pin
        changes = []
        for slot, val in updates:
            value = sha256(bytes([val])).digest()
            before = archive.pin
            receipt = archive.write(slot, rows[slot], value)
            assert source.evaluate(before, slot, rows[slot], receipt, value) == archive.pin
            changes.append((slot, rows[slot], value, 1))
            rows[slot] = value
        new, joint = batch.prove(archive, old, highwater, changes)
        assert batch.verify(source, old, highwater, changes, joint) == new == archive.pin
        highwater = max(highwater, max(i+1 for i, _ in updates))
        cache.advance()
        heads.append((new, rows.copy()))
        counts.append(len(joint))
    for pin, values in heads:
        for i, row in enumerate(values):
            actual, native_opening = archive.open(pin, i)
            assert actual == row and source.evaluate(pin, i, row, native_opening) == pin
            old_row, proof = cache.open(pin, i)
            assert old_row == row
            voter.verify(pin, i, row, proof)
    before = archive.pin
    try:
        with archive.transaction():
            archive.write(0, rows[0], empty)
            archive.write(0, rows[0], empty)
    except ValueError:
        pass
    assert archive.pin == before and archive.open(before, 0)[0] == rows[0]
    reject(lambda: voter.verify(before, 0, rows[1], cache.open(before, 0)[1]))
    return dict(issuances=len(heads), original_coordinates=len(heads)*len(rows), joint_sizes=counts,
                table_in_detached_reader=source.registry is not None, live_epochs=sum(map(len, cache.pages.values())))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    registry = Registry(PublicSchedule(read(args.parameters), 2, 64))
    print(json.dumps(dict(rotating=check(registry, False), fixed=check(registry, True))))
