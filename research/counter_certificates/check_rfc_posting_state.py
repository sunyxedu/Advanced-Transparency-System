"""Compare every original SHA root, map updates and old-window reads to independent oracles."""

import json
import random
from dataclasses import replace
from hashlib import sha256
from struct import pack

from check_rfc_catalog_argument import frame
from rfc_catalog_query import Query
from rfc_posting_state import GENESIS, MapPath, PostingIndex, verify_read, verify_step


def tree(values, tag):
    if len(values) == 1:
        return values[0]
    mid = 1 << ((len(values)-1).bit_length()-1)
    return sha256(tag + tree(values[:mid], tag) + tree(values[mid:], tag)).digest()


def keyed_hash(pairs):
    if not pairs:
        return sha256(b'\x17').digest()
    if len(pairs) == 1:
        key, items = pairs[0]
        leaves = [sha256(b'\x02'+pack('>II', key, i)+digest).digest() for i, digest in items]
        return sha256(b'\x15'+pack('>II', key, len(items))+tree(leaves, b'\x03')).digest()
    depth = 32 - (pairs[0][0] ^ pairs[-1][0]).bit_length()
    bit = 1 << (31-depth)
    split = next(j for j, (key, _) in enumerate(pairs) if key & bit)
    return sha256(b'\x16' + bytes([depth]) + keyed_hash(pairs[:split]) + keyed_hash(pairs[split:])).digest()


def rejected(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('accepted modified evidence')


def check():
    rng = random.Random(1987)
    fixed = [0, 1, 2, 7, 13, 1 << 31, (1 << 31) + 1, (1 << 32)-1]
    inputs = [(b'', ()), (b'\xff\x01', ()), (frame([7, 7]), (7,))]
    for i in range(112):
        labels = rng.choices(fixed + [rng.getrandbits(32)], k=rng.randrange(6))
        inputs.append((frame(labels, bytes([i])), set(labels)))
    archive = PostingIndex()
    state = GENESIS
    raw, pins, posts = [], [GENESIS.raw], {}
    cases, rejected_steps, rejected_reads = 0, 0, 0
    for i, (value, labels) in enumerate(inputs):
        step = archive.append(value)
        verify = lambda fact: verify_step(state, value, fact)
        updated = verify(step)
        assert updated == archive.state
        raw.append(sha256(b'\0'+value).digest())
        pins.append(tree(raw, b'\1'))
        for k in labels:
            posts.setdefault(k, []).append((i, raw[-1]))
        assert (updated.raw, updated.mapping) == (pins[-1], keyed_hash(sorted(posts.items())))
        if step.updates:
            rejected(lambda: verify(replace(step, updates=step.updates[:-1])))
            rejected_steps += 1
            path, peaks = step.updates[-1]
            if path.path:
                d, sibling = path.path[-1]
                bad = replace(path, path=path.path[:-1]+((d, bytes(32)),))
                rejected(lambda: verify(replace(step, updates=step.updates[:-1]+((bad, peaks),))))
                rejected_steps += 1
        if i:
            rejected(lambda: verify(replace(step, raw_peaks=())))
            rejected_steps += 1
        state = updated
        for _ in range(16):
            pin = rng.randrange(i+2)
            begin, end = sorted([rng.randrange(pin+1), rng.randrange(pin+1)])
            key = rng.choice(fixed+[rng.getrandbits(32)])
            q = Query(key, begin, end, rng.randrange(2) == 1)
            evidence = archive.read(pin, q)
            expected = tuple((j, inputs[j][0]) for j in range(begin, end) if key in inputs[j][1])
            assert verify_read(state, pin, pins[pin], q, evidence) == (expected[-1:] if q.latest else expected)
            if 0 < pin < i+1 and cases % 21 == 0:
                rejected(lambda: verify_read(state, pin, bytes(32), q, evidence))
                rejected_reads += 1
            if evidence.opening and evidence.opening.records and cases % 17 == 0:
                bad = replace(evidence, opening=replace(evidence.opening, records=()))
                rejected(lambda: verify_read(state, pin, pins[pin], q, bad))
                rejected_reads += 1
            cases += 1
    rejected(lambda: verify_read(state, len(raw), pins[-1], Query(0, 0, len(raw)),
                                 replace(archive.read(len(raw), Query(0, 0, len(raw))), path=MapPath(None, ()))))
    return dict(raw_cuts=len(pins), old_reads=cases, rejected_steps=rejected_steps,
                rejected_reads=rejected_reads+1)


if __name__ == '__main__':
    print(json.dumps(check()))
