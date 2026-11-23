"""Check coded old paths, nonlinear confusion cliques and the space-address witnesses for depth-limited recomputation."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

from coded_native_archive import Archive, Input, LivePairs, Shape
from packed_digit_runs import require


OUT = Path("tmp/coded-native-archive-2026-11-23")


def fresh(i, t):
    return sha256(i.to_bytes(8, "big") + t.to_bytes(8, "big")).digest()


def synthetic(shape, updates):
    data = Input([fresh(i, 0) for i in range(len(shape.leaf))], shape=shape)
    live = LivePairs()
    live.update(data)
    for t, slots in enumerate(updates, 1):
        data.append({i: fresh(i, t) for i in slots})
        live.update(data)
    return data, live


def validate(data, live):
    metrics = []
    for wide in (False, True):
        encoder = Archive(data, cross_time=wide)
        if not wide:
            assert encoder.seed_count == live.seeds
            assert all(tuple(live.words.get(v, ())) == words for v, words in encoder.data.items())
            assert all(tuple(live.changes.get(v, ())) == series for v, series in encoder.changes.items())
        maximum, checked, dates = 0, 0, 0
        for t in range(data.epoch + 1):
            for i in range(len(data.shape.leaf)):
                proof, work = encoder.proof(i, t)
                assert proof == data.ordinary(i, t)
                checked += 1
                dates += work["other_dates"]
                maximum = max(maximum, work["generator_joins"])
        assert len(encoder.values_wire()) == 32 * encoder.words
        metrics.append(dict(cross_time=wide, words=encoder.words, literal=encoder.literal_words,
                            nonlinear_genie_seeds=encoder.seed_count, common_clock_bytes=len(encoder.clock_wire()),
                            path_queries=checked, maximum_generator_joins=maximum,
                            other_version_reads=dates))
    return metrics


def nonlinear_cliques():
    # Exhaust all one-bit labels. No hash inversion or inference from the published independent root label.
    # The primitive leaves permit either height-one family to be evaluated in the allowed time/space domain.
    pairs = ((0, 2), (1, 2), (1, 3))
    words = tuple(product((0, 1), repeat=4))
    results = []
    for wide in (False, True):
        demands = []
        if wide:
            demands += [((0, 1), (2, 3)), ((2, 3), (0, 1))]
            seeds = (0, 1)
            code = lambda bits: tuple(bits[i] ^ bits[i + 2] for i in range(2))
        else:
            for i, j in pairs:
                demands.extend([((i,), (j,)), ((j,), (i,))])
            seeds = (0,)
            code = lambda bits: tuple(bits[i] ^ bits[j] for i, j in pairs)
        def confuses(x, y):
            return any(all(x[j] == y[j] for j in have) and any(x[j] != y[j] for j in need) for have, need in demands)
        clique = [v for v in words if not any(v[i] for i in seeds)]
        assert all(confuses(x, y) for i, x in enumerate(clique) for y in clique[i + 1:])
        assert all(not confuses(x, y) or code(x) != code(y) for i, x in enumerate(words) for y in words[i + 1:])
        assert len(set(map(code, words))) == len(clique)
        results.append(len(clique))
    return results


def spatial_bands(data, slots, radius):
    """Check every permitted site at every old or future cut, not just the accesses of one sample decoder."""
    shape = data.shape
    depth = (len(shape.leaf) - 1).bit_length()
    assert len(shape.leaf) == 1 << depth and min(radius, depth) >= 0
    step, updated = radius + 2, Counter(slots)
    chosen, strips, tasks = {}, {}, []
    level = {}
    for i, (a, b) in enumerate(shape.spans):
        level[i] = (b - a).bit_length() - 1
    for h in range(step, depth, step):
        for parent, pair in enumerate(shape.kids):
            if pair is None or level[parent] != h + 1:
                continue
            def mass(k):
                a, b = shape.spans[k]
                return sum(updated[i] for i in range(a, b))
            victim, safe = sorted(pair, key=mass, reverse=True)
            chosen[parent] = safe
            a, b = shape.spans[victim]
            for t, slot in enumerate(slots, 1):
                if a <= slot < b:
                    path = [shape.leaf[slot]] + [p for p, _, _ in shape.path(slot)]
                    band = tuple((path[j], t) for j in reversed(range(h - radius - 1, h + 1)))
                    assert all(k not in strips for k in band)
                    for k in band:
                        strips[k] = band
                    tasks.append((h, safe, t, band))
    assert len(tasks) >= len(slots) * ((depth - 1) // step) / 2
    done, witnesses = set(), 0
    for h, safe, t, band in sorted(tasks, key=lambda item: -item[0]):
        cursor = safe
        while shape.kids[cursor]:
            cursor = chosen.get(cursor, shape.kids[cursor][0])
        slot = shape.spans[cursor][0]
        route = tuple(shape.path(slot))
        assert any(sibling == band[0][0] for _, _, sibling in route)
        allowed = {v for v, _, _ in route}
        for _, _, sibling in route:
            stack = [(sibling, 0)]
            while stack:
                site, relative = stack.pop()
                if shape.kids[site]:
                    allowed.add(site)
                    if relative < radius:
                        stack.extend((child, relative + 1) for child in shape.kids[site])
        for site in allowed:
            for stamp in data.dates[site]:
                v = site, stamp
                other = strips.get(v)
                if other is None or other in done:
                    continue
                at = other.index(v)
                assert at + 1 < len(other)
                child, creation = other[at + 1]
                assert child in shape.kids[site] and creation == stamp
                assert data.at(child, stamp) == data.values[child][data.dates[child].index(creation)]
                witnesses += 1
        done.add(band)
    return len(tasks), witnesses


def finite():
    rng = Random(9913)
    tested = 0
    for width in range(1, 14):
        for splitter in (lambda n: n // 2, lambda n: 1):
            geometry = Shape(width, splitter)
            for _ in range(3):
                updates = [[i for i in range(width) if rng.randrange(4) == 0] for _ in range(9)]
                data, live = synthetic(geometry, updates)
                validate(data, live)
                tested += 1
    demo, state = synthetic(Shape(4), [[0], [2]])
    examples = validate(demo, state)
    assert [v["words"] for v in examples] == [3, 2]
    # If one off-path height-one call is allowed, no advice at all is needed for this same tiny fixture.
    assert all((demo.ordinary(i, t)[-1] == demo.combine(*(demo.at(c, t) for c in
               demo.shape.kids[list(demo.shape.path(i))[-1][2]]))) for i in range(4) for t in range(3))
    # Guesses at a legitimate parent site use *different* operands. They are outside the exact-call theorem.
    l, r = demo.shape.kids[0]
    given, hidden, root = demo.at(l, 1), demo.at(r, 1), demo.at(0, 1)
    hits = [suffix for suffix in range(256) if demo.combine(given, hidden[:-1] + bytes([suffix])) == root]
    assert hits == [hidden[-1]]
    bands = []
    for h in (3, 4, 5, 6):
        n = 1 << h
        slots = [rng.randrange(n) for _ in range(2 * n)]
        data, _ = synthetic(Shape(n), [[x] for x in slots])
        for radius in range(h - 1):
            count, probes = spatial_bands(data, slots, radius)
            bands.append([n, radius, count, probes])
    return dict(shape_histories=tested, nonlinear_confusion_clique_sizes=nonlinear_cliques(),
                different_time_controls=examples, noncanonical_hash_guesses=256, omitted_sibling_bits=8,
                all_epoch_spatial_checks=bands)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, default=OUT / "finite.json")
    args = ap.parse_args()
    result = finite()
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
