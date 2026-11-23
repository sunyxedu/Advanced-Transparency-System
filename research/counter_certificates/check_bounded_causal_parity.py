"""Compare native causal repair with the literal polynomial and signed-log-derived field values."""

import argparse
from hashlib import sha256
from itertools import combinations
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from bounded_causal_parity import G, P, ROOT, Historical, Publisher, build, restore, words, write_archive
from ct_cold_disclosure import TreeHash
from source_public_sample import load


def literal(source, capacity):
    points = [pow(G, j, P) for j in range(len(source) + capacity)]
    out = []
    for t in range(len(source)):
        total = 0
        for i, x in enumerate(source[:t + 1]):
            coefficient = 1
            for j in range(1, capacity):
                coefficient = coefficient * (points[i] - points[t + j]) % P
            total = (total + x * coefficient) % P
        out.append(total)
    return out


def rejected(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError(f'accepted invalid {function.__name__} call')


def check():
    rng = Random(12914)
    queries = unknown = 0
    for cap in [1, 2, 3, 4, 5, 9, 17, 31, 64]:
        n = 39
        source = [rng.randrange(P) for _ in range(n)]
        source[:5] = [0, P - 1, 1, 0, 2**32]
        reference = literal(source, cap)
        with Publisher(cap) as blocked, Publisher(cap, blocked=False) as scalar:
            # A bad batch must leave the previous state usable and unchanged.
            rejected(blocked.extend, [1, P])
            result = []
            for value in source:
                result.extend(blocked.extend([value]))
            assert result == reference == list(scalar.extend(source))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'archive'
            write_archive(path, cap, result)
            assert path.stat().st_size == 16 + 8 * n
            with Historical(path) as reader:
                rejected(reader.prefix, 1, 2)
                rejected(reader.prefix, n + 1, 1)
                for k in range(n + 1):
                    maximum = min(k, cap)
                    sizes = range(maximum + 1) if k <= 7 else {0, 1, maximum, rng.randint(0, maximum)}
                    for r in sizes:
                        sets = (combinations(range(k), r) if k <= 7 else
                                [tuple(range(k - r, k)), tuple(sorted(rng.sample(range(k), r)))])
                        packet = reader.prefix(k, r)
                        assert len(packet) == r
                        if r:
                            assert packet[:-1] == reader.prefix(k, r - 1)
                        for ids in sets:
                            corrupted = source[:k]
                            for j in ids:
                                corrupted[j] = P - 1
                            actual = restore(corrupted, ids, packet, cap)
                            assert list(actual) == [source[j] for j in ids], (k, r, cap, ids)
                            unknown += r
                            queries += 1
                rejected(restore, source, [n], reader.prefix(n, 1), cap)
                if cap >= 2:
                    rejected(restore, source, [1, 1], reader.prefix(n, 2), cap)
                    rejected(restore, source, [2, 1], reader.prefix(n, 2), cap)
    return dict(cases=queries, erased_words=unknown, native_equal_to_direct_formula=True)


def run(case, rounds, output):
    folder = output / case
    folder.mkdir(parents=True, exist_ok=True)
    ct = case == 'sabre'
    path = Path('tmp/checkpoint-boundaries-2026-11-19') / ('sabre8192.json' if ct else 'go49152.json')
    verifier = (Path(__file__).with_name('ct_public_prefix.py').resolve() if ct else
                Path('tmp/monotone-graph-2026-11-21/go-note/check'))
    corpus = path.read_bytes()
    sample = load(corpus, verifier, 'sabre' if ct else None)
    assert sample.base == 0
    rows = words(int.from_bytes(TreeHash.leaf(v)[:7], 'little') for v in sample.rows)
    report = dict(signed_size=sample.signed_size, original_prefix=len(rows),
                  original_rfc=sample.tree.at(len(rows)).root.hex(), corpus=sha256(corpus).hexdigest(),
                  cpu_affinity=sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else None)
    capacities = {}
    rng = Random(13045)
    for cap in (31, 255, 1023):
        timed = {'blocked': [], 'scalar': []}
        reference = None
        for trial in range(rounds):
            for method in (('blocked', 'scalar') if trial % 2 == 0 else ('scalar', 'blocked')):
                start = perf_counter()
                with Publisher(cap, blocked=method == 'blocked') as writer:
                    ready = perf_counter()
                    parities = writer.extend(rows)
                    finish = perf_counter()
                timed[method].append(dict(setup=ready - start, append=finish - ready))
                if reference is None:
                    reference = parities
                else:
                    assert reference == parities
        area = folder / f'capacity-{cap}.bin'
        if not area.exists():
            write_archive(area, cap, reference)
        assert area.stat().st_size == 16 + 8 * len(rows)
        tested = []
        with Historical(area) as reader:
            assert reader.capacity == cap
            # Check every persisted parity, including any archive from a previous run.
            for hi in range(cap, len(rows) + cap, cap):
                end = min(len(rows), hi)
                assert reader.prefix(end, end - (hi - cap))[::-1] == reference[hi - cap:end]
            for n in sorted({min(len(rows), 128), len(rows) // 2, len(rows) - 1, len(rows)}):
                for r in sorted({1, min(7, n, cap), min(64, n, cap), min(255, n, cap), min(n, cap)}):
                    for clustered in (False, True):
                        start = n // 2 - r // 2
                        ids = tuple(range(start, start + r)) if clustered else tuple(sorted(rng.sample(range(n), r)))
                        known = rows[:n]
                        for i in ids:
                            known[i] = 0
                        tic = perf_counter()
                        reply = reader.prefix(n, r)
                        read = perf_counter() - tic
                        tic = perf_counter()
                        recovered = restore(known, ids, reply, cap)
                        duration = perf_counter() - tic
                        assert list(recovered) == [rows[i] for i in ids]
                        tested.append(dict(prefix=n, erasures=r, clustered=clustered, archive_words=r,
                                           raw_publisher_words=0, read=read, decode=duration))
        capacities[cap] = dict(times=timed, median_append={k: median(v['append'] for v in p)
                                                            for k, p in timed.items()},
                               stored_bytes=area.stat().st_size, archive_sha256=sha256(area.read_bytes()).hexdigest(),
                               terminal_word=reference[-1], verified_queries=tested)
    report['capacities'] = capacities
    (folder / 'checked.json').write_text(json.dumps(report, indent=2) + '\n')
    print(case, {k: z['median_append'] for k, z in capacities.items()}, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['small', 'go', 'sabre'])
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--output', type=Path, default=ROOT)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('rounds must be positive')
    if args.build:
        build()
    if args.action == 'small':
        result = check()
        args.output.mkdir(exist_ok=True, parents=True)
        (args.output / 'tiny.json').write_text(json.dumps(result) + '\n')
        print(result, flush=True)
    else:
        run(args.action, args.rounds, args.output)
