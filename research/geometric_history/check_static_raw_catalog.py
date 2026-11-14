"""Exact stateless correspondence and output-sensitive range/latest checks."""

from dataclasses import replace
import json

from .check_streamed_primitives import OnePass, rejected
from .counted_history import build_tree, empty_root, key_for
from .shared_witness_archive import CompleteChronicle
from .static_raw_catalog import (DOMAIN, Evidence, State, Statement, advice, entries, genesis,
                                 make_window, verify, verify_window)


def main():
    counts = dict(intervals=0, catalog_queries=0, latest_queries=0, rejections=0)
    context = 'stateless-raw/comma-prefix-mapper-v1'
    raw = CompleteChronicle(context, 'raw')
    records = (b'', b'|opaque', b'a,b,a|one', b'a|two', b'b,c|three',
               b','.join(str(i).encode() for i in range(23)) + b'|wide',
               b'late|' + b'x' * 513, b'a|same', b'a|same')
    states = [genesis(context)]
    for i, value in enumerate(records):
        raw.append(value.hex())
        states.append(State(context, i + 1, raw.root(i + 1),
                            states[-1].raw_bytes + len(value),
                            states[-1].incidences + len(entries(context, i, (value,)))))
    keys = [key_for(x) for x in (b'a', b'b', b'late', b'3', b'missing')]
    for first in range(len(states)):
        for last in range(first, len(states)):
            values = entries(context, first, records[first:last])
            sorted_values = tuple(sorted(values, key=lambda row: row[:2]))
            tree = build_tree(context, DOMAIN, sorted_values)
            statement = Statement(states[first], states[last], tree.root)
            controls = tuple(advice(values)) if first != last else ()
            evidence = Evidence(OnePass(records[first:last]), raw.frontier(first) if first != last else (),
                                OnePass(controls))
            actual, work = verify(statement, evidence)
            assert actual == sorted_values and work['raw_bytes'] == sum(map(len, records[first:last]))
            counts['intervals'] += 1
            if first < last:
                for changed in (replace(statement, root='0' * 64),
                                replace(statement, new=replace(statement.new, raw_bytes=statement.new.raw_bytes + 1)),
                                replace(statement, new=replace(statement.new, incidences=statement.new.incidences + 1))):
                    counts['rejections'] += rejected(lambda: verify(changed,
                        Evidence(records[first:last], raw.frontier(first), controls)))
                counts['rejections'] += rejected(lambda: verify(statement,
                    Evidence(records[first:last] + (b'',), raw.frontier(first), controls)))
                if controls:
                    counts['rejections'] += rejected(lambda: verify(statement,
                        Evidence(records[first:last], raw.frontier(first), controls[:-1])))
            for key in keys:
                for start, stop in sorted({(first, last), (first, first), (last, last), ((first + last) // 2, last)}):
                    expected = tuple((row[1], records[row[1]]) for row in sorted_values
                                     if row[0] == key and start <= row[1] < stop)
                    for latest in (False, True):
                        packet = make_window(tree, sorted_values, key, start, stop, raw, latest)
                        result = verify_window(statement, key, start, stop, packet, latest)
                        assert result == (expected[-1:] if latest else expected)
                        if latest:
                            assert len(packet.payloads) <= 1
                            counts['latest_queries'] += 1
                        else:
                            counts['catalog_queries'] += 1
                        if packet.payloads:
                            counts['rejections'] += rejected(lambda: verify_window(statement, key, start, stop,
                                replace(packet, payloads=(packet.payloads[0] + b'!',) + packet.payloads[1:]), latest))
    bad = Statement(states[0], replace(states[0], raw_bytes=1), empty_root(context, DOMAIN))
    counts['rejections'] += rejected(lambda: verify(bad, Evidence((), (), ())))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
