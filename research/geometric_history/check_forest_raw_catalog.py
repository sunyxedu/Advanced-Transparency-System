"""Independent tree geometry, full raw correspondence, and source cover checks."""

from dataclasses import replace
import json
from random import Random

from .check_streamed_primitives import OnePass, rejected
from .counted_history import branch_hash, empty_root, key_for, leaf_hash
from .forest_raw_catalog import (Evidence, ForestBuilder, PrefixBuilder,
                                 prepare, segments, verify)
from .static_raw_catalog import make_window, verify_window


def recursive_parts(first, stop):
    """Intersect a containing complete tree; no greedy carry/decomposition."""
    out = []
    if first == stop:
        return ()

    def visit(start, size):
        if start >= stop or start + size <= first:
            return
        if first <= start and start + size <= stop:
            out.append((start, size))
            return
        visit(start, size // 2)
        visit(start + size // 2, size // 2)

    visit(0, 1 << (stop - 1).bit_length())
    return tuple(out)


def source_tree(context, records):
    """Literal CT-shaped recursion, independent of both forest builders."""
    if not records:
        return empty_root(context, 'raw')
    if len(records) == 1:
        return leaf_hash(context, 'raw', records[0].hex())
    at = 1 << ((len(records) - 1).bit_length() - 1)
    return branch_hash(context, 'raw', len(records), source_tree(context, records[:at]),
                       source_tree(context, records[at:]))


def main():
    rng, context = Random(202611147), 'local-forest/comma-prefix-v1'
    counts = dict(intervals=0, geometry_checks=0, prefix_covers=0, range_queries=0,
                  latest_queries=0, rejections=0, high_ordinal_cases=0)
    for first in range(65):
        for length in range(65):
            actual = segments(first, first + length)
            assert actual == recursive_parts(first, first + length)
            if length:
                assert len(actual) <= 2 * (length.bit_length() - 1) + 2
                assert max(size for _, size in actual) <= length
            counts['geometry_checks'] += 1
    for bits in (16, 64, 256):
        for first in ((1 << bits) - 1, 1 << bits, (1 << bits) + 1):
            for length in (1, 2, 3, 7, 19):
                assert segments(first, first + length) == recursive_parts(first, first + length)
                records = tuple(b'a,a,b|payload' for _ in range(length))
                statement, evidence, ordered, tree = prepare(context, first, records)
                answer, work = verify(statement, evidence)
                assert answer == ordered
                assert work['source_branches'] + work['source_roots'] == length
                assert set(vars(evidence)) == {'records', 'controls'}
                assert set(vars(statement)) == {'context', 'first', 'stop', 'raw_bytes', 'count',
                                                 'source_roots', 'root'}
                counts['high_ordinal_cases'] += 1
    raw = tuple((b'a,b,a|x', b'|zero-label', b'', b'b|longer', b'c,a|x')[i % 5]
                for i in range(32))
    for first in range(12):
        for length in (1, 2, 3, 5, 8, 13):
            records = raw[first:first + length]
            statement, evidence, ordered, tree = prepare(context, first, records)
            answer, work = verify(statement, Evidence(OnePass(evidence.records), OnePass(evidence.controls)))
            assert answer == ordered
            assert work['source_branches'] == length - len(statement.source_roots)
            expected_roots = tuple(source_tree(context, raw[start:start + size])
                                   for start, size in recursive_parts(first, first + length))
            assert statement.source_roots == expected_roots
            expected = []
            for i in range(first, first + length):
                prefix = raw[i].partition(b'|')[0]
                labels = set(prefix.split(b',')) if prefix else set()
                expected.extend((key_for(label), i, leaf_hash(context, 'raw', raw[i].hex())) for label in labels)
            assert ordered == tuple(sorted(expected, key=lambda row: row[:2]))

            class Raw:
                values = tuple(x.hex() for x in raw)

            for key in map(key_for, (b'a', b'b', b'missing')):
                for low, high in ((first, first + length), (first, first), (first + length // 2, first + length)):
                    wanted = tuple((i, raw[i]) for k, i, _ in ordered if k == key and low <= i < high)
                    for latest in (False, True):
                        packet = make_window(tree, ordered, key, low, high, Raw(), latest)
                        assert verify_window(statement, key, low, high, packet, latest) == (wanted[-1:] if latest else wanted)
                        counts['latest_queries' if latest else 'range_queries'] += 1
            for altered in (replace(statement, raw_bytes=statement.raw_bytes + 1),
                            replace(statement, count=statement.count + 1),
                            replace(statement, root='0' * 64),
                            replace(statement, source_roots=('0' * 64,) + statement.source_roots[1:])):
                counts['rejections'] += rejected(lambda: verify(altered, evidence))
            for records_bad in (records[:-1], records + (b'',), (records[0] + b'!',) + records[1:]):
                counts['rejections'] += rejected(lambda: verify(statement, replace(evidence, records=records_bad)))
            counts['rejections'] += rejected(lambda: verify(statement, replace(evidence, controls=evidence.controls + (0,))))
            if len(statement.source_roots) > 1 and len(set(statement.source_roots)) > 1:
                counts['rejections'] += rejected(lambda: verify(statement, replace(evidence, records=tuple(reversed(records)))))
            counts['intervals'] += 1
    for count in range(33):
        for trial in range(5):
            prefix, start = PrefixBuilder(context), 0
            while start < count:
                stop = min(count, start + rng.randrange(1, 9))
                statement, _, _, _ = prepare(context, start, raw[start:stop])
                prefix.append(start, stop, statement.source_roots)
                assert prefix.root() == source_tree(context, raw[:stop])
                assert len(prefix.stack) == stop.bit_count()
                start = stop
            assert prefix.root() == source_tree(context, raw[:count])
            counts['prefix_covers'] += 1
    prefix = PrefixBuilder(context)
    one, evidence, _, _ = prepare(context, 0, raw[:1])
    prefix.append(0, 1, one.source_roots)
    counts['rejections'] += rejected(lambda: prefix.append(0, 1, one.source_roots))
    counts['rejections'] += rejected(lambda: prefix.append(2, 3, one.source_roots))
    counts['rejections'] += rejected(lambda: prefix.append(1, 2, ()))
    counts['rejections'] += rejected(lambda: replace(one, source_roots=()))
    counts['rejections'] += rejected(lambda: replace(one, stop=0))
    counts['rejections'] += rejected(lambda: prepare(context, 0, ()))
    counts['rejections'] += rejected(lambda: ForestBuilder(context, 0, 1).finish())
    counts['rejections'] += rejected(lambda: segments(True, 3))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
