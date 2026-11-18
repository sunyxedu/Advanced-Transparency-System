"""Reduce colored predecessor to one known-key latest query at an original signed cut."""

import argparse
from bisect import bisect_right
from itertools import combinations, product
import json
from random import Random

from certified_rank_source import Certification, Producer, Role, Suite
import check_selective_raw as raw
from coarse_rank_source import Reader
from historical_latest_locator import HistoricalLocator
from online_cut_locator import OnlineCuts
from original_cut_locator import CutLocator
from rank_page_batches import Block, Ed25519, MLDSA44


BOTTOM = 2


def schedule(n, q, points):
    slices = n//q
    assert n%q == 0 and len(points) == n and len(dict(points)) == n
    latest, columns = {}, [[] for _ in range(slices)]
    for point, color in sorted(points):
        high, low = divmod(point, slices)
        assert 0 <= high < n and color in (0, 1)
        columns[low].append((high, color))
        latest[high] = color
    records, cuts = [], []
    previous = BOTTOM
    for high in range(n):
        records.append((high, previous))
        previous = latest.get(high, previous)
    for column in columns:
        records.extend(column)
        pad = -len(column)%q if column else q
        records.extend([(None, None)]*pad)
        cuts.append(len(records))
    assert 2*n <= len(records) <= 3*n and all(cut%q == 0 for cut in cuts)
    return records, cuts


def oracle(points, x):
    pos = bisect_right(points, (x, BOTTOM))
    return points[pos-1][1] if pos else BOTTOM


def exhaustive():
    instances = queries = 0
    for n, q in ((2,1), (4,2), (4,4)):
        slices = n//q
        for keys in combinations(range(n*slices), n):
            for colors in product(range(2), repeat=n):
                points = list(zip(keys, colors))
                records, cuts = schedule(n, q, points)
                state = {}
                at = 0
                for low, cut in enumerate(cuts):
                    for high, bit in records[at:cut]:
                        if high is not None:
                            state[high] = bit
                    for high in range(n):
                        assert state[high] == oracle(points, high*slices+low)
                        queries += 1
                    at = cut
                instances += 1
    return dict(instances=instances, queries=queries)


def signed(n, q, seed, scheme):
    rng = Random(seed)
    slices = n//q
    # Leave the first high bucket empty, and deliberately crowd one low slice.
    crowded = [i*slices+1 for i in range(1, n//2)]
    taken = set(crowded)
    rest = [x for x in range(slices, n*slices) if x not in taken and x%slices != slices-1]
    selected = crowded+rng.sample(rest, n-len(crowded))
    points = sorted((x, rng.randrange(2)) for x in selected)
    records, cuts = schedule(n, q, points)
    original, keys = raw.example_suite(), [scheme.new_key() for _ in range(4)]
    public = [pk for pk, _ in keys]
    suite = Suite(original, scheme, public, batch=32, mixed=True)
    reader_suite = Suite(original, scheme, public, batch=32, mixed=True)
    writer = Producer(suite, raw.decode_labels)
    roles = [Role(suite, i, key, raw.decode_labels) for i, (_, key) in enumerate(keys)]
    locator = HistoricalLocator(len(records).bit_length(), seed)
    online = OnlineCuts(len(records).bit_length(), len(records)//q, seed)
    labels = [b'predecessor/'+i.to_bytes(2, 'big') for i in range(n)]
    normalized = [raw.key_for(original.config['mapper_id'], label) for label in labels]
    assert len(set(normalized)) == n
    original_by_size = {}
    inputs = []
    policy = suite.rank.policy
    for number, (key, color) in enumerate(records, 1):
        blob = raw.encode_record([]) if key is None else raw.encode_record([labels[key]], bytes([color]))
        writer.append(blob)
        identifier = () if key is None else (key,)
        inputs.append((identifier, blob))
        locator.append(identifier, blob)
        online.append(identifier, blob)
        for role in roles:
            role.append(blob)
        if number%q:
            continue
        if policy.uses_auxiliary:
            for i in range(len(suite.archive.blocks), writer.index.tape.count//policy.size):
                root = roles[0].blocks[i][0]
                assert all(r.blocks[i][0] == root for r in roles)
                voters = tuple((r.member, r.blocks[i][1]) for r in roles if r.member != i%4)
                suite.archive.add(Block(i, root, voters))
        pin = writer.prepare()
        assert online.publish() == pin.sequence-1
        assert all(r.prepare() == pin for r in roles)
        voters = tuple(r.vote(pin) for r in roles if r.member != pin.sequence%4)
        cert = pin.identity(), voters
        writer.accept(pin, Certification(policy, [cert]))
        for role in roles:
            role.finish(pin)
        original_by_size[number] = pin, cert
    writer.detach()
    del keys, role, roles
    static = CutLocator(inputs, cuts)
    queries = seeded = bottom = 0
    for low, size in enumerate(cuts):
        cp, cert = original_by_size[size]
        client = Reader(reader_suite, Certification(reader_suite.rank.policy, [cert]))
        for high in range(n):
            proof = writer.latest(cp, normalized[high])
            assert proof['head']['selected'] == cp and proof['head']['extension'] is None
            found, accepted = client.latest(cp, normalized[high], proof)
            position, blob = locator.latest(high, size)
            assert static.latest(high, low)[0] == (position, blob)
            assert online.latest(high, cp.sequence-1) == (position, blob)
            assert found and accepted['raw_position'] == position and accepted['raw'] == blob
            value = oracle(points, high*slices+low)
            assert blob[-1] == value
            queries += 1
            seeded += position < n
            bottom += value == BOTTOM
    assert not reader_suite.archive.blocks and seeded and bottom
    return dict(points=n, raw_publication_stride=q, selected_cuts=len(cuts), raw_records=len(records),
                all_cuts=len(original_by_size), rows=cp.rows, full_queries=queries, seed_answers=seeded,
                bottom_answers=bottom, auxiliary_batches=len(suite.archive.blocks))


if __name__ == '__main__':
    args = argparse.ArgumentParser()
    args.add_argument('--ml-dsa', action='store_true')
    scheme = MLDSA44() if args.parse_args().ml_dsa else Ed25519()
    cases = [signed(*geometry, scheme) for geometry in ((16,1,18), (32,4,71), (64,16,212))]
    print(json.dumps(dict(scheme=scheme.name.decode(), exhaustive=exhaustive(), signed=cases, timing_run=False),
                     indent=2))
