"""False catalog/answer acceptance with complete raw checks at toy parameters."""

from dataclasses import replace
import json

from .check_forest_raw_catalog import source_tree
from .check_streamed_primitives import OnePass, rejected
from .counted_history import build_tree, key_for, leaf_hash
from .forest_raw_catalog import Evidence, PrefixBuilder, Statement, source_projection, verify
from .set_hash_attack import required_columns
from .set_hash_catalog_counterexample import (SetWitness, ToyProfile, check_weak_relation,
                                              forge_catalog, row_sum)
from .static_raw_catalog import DOMAIN, advice, make_window, verify_window


def labels(raw):
    head = raw.partition(b'|')[0]
    return set(head.split(b',')) if head else set()


def expected(context, first, records):
    return tuple(sorted((key_for(label), first + i, leaf_hash(context, 'raw', raw.hex()))
                        for i, raw in enumerate(records) for label in labels(raw)))


def fixtures(count, rich):
    records, replacements = [], []
    if rich:
        records.append(b'|zero-label-before')
    for i in range(count):
        names = (b'a', b'a,a,b', b'c,a,c', b'b,c,a,b')[i % 4] if rich else b'a'
        body = str(i).encode() + b':0'
        index = len(records)
        records.append(names + b'|' + body)
        replacements.append((index, names + b'|' + body[:-1] + b'1'))
        if rich and i % 5 == 0:
            records.append(b'|zero-label-between')
    if rich:
        records.append(b'')
    return tuple(records), tuple(replacements)


def main():
    counts = dict(profiles=0, honest_relations=0, accepted_false_relations=0,
                  changed_records=0, changed_rows=0, wrong_range_answers=0,
                  wrong_latest_answers=0, exact_relation_rejections=0,
                  genuine_prefix_roots=0, malformed_rejections=0)
    last = None
    for dimension, bits in ((1, 1), (1, 3), (2, 1), (2, 2), (2, 3), (2, 4), (3, 2), (3, 3), (4, 2)):
        profile = ToyProfile(dimension, bits)
        for rich in (False, True):
            context = f'set-negative/{dimension}/{bits}/{int(rich)}'
            first = (1 << 80) + 3 if rich else 0
            records, replacements = fixtures(required_columns(dimension, bits), rich)
            # These roots and all genuine records are fixed BEFORE choosing flips.
            actual, roots, work = source_projection(context, first, first + len(records), records)
            candidate = forge_catalog(profile, context, first, records, replacements)
            genuine, forged = candidate.genuine, candidate.forged
            assert candidate.genuine_rows == expected(context, first, records)
            assert candidate.witness.rows == expected(context, first, candidate.replacement_records)
            assert candidate.witness.records == records
            assert replace(forged, root=genuine.root) == genuine and forged.root != genuine.root
            assert forged.source_roots == roots and forged.raw_bytes == work['raw_bytes']
            assert forged.count == len(actual)
            assert tuple(map(len, records)) == tuple(map(len, candidate.replacement_records))
            assert all(labels(a) == labels(b) for a, b in zip(records, candidate.replacement_records))
            honest = SetWitness(OnePass(records), OnePass(candidate.genuine_rows))
            assert check_weak_relation(profile, genuine, honest)[0] == candidate.genuine_rows
            rows, checked = check_weak_relation(profile, forged,
                                                SetWitness(OnePass(records), OnePass(candidate.witness.rows)))
            assert rows != candidate.genuine_rows
            assert checked['raw_records'] == len(records) and checked['vector_hashes'] == 2 * len(rows)
            assert checked['raw_bytes'] == sum(map(len, records))
            assert len(rows) == sum(len(labels(raw)) for raw in records)
            assert all(a[:2] < b[:2] for a, b in zip(rows, rows[1:]))
            if not first:
                prefix = PrefixBuilder(context)
                prefix.append(first, forged.stop, forged.source_roots)
                assert prefix.root() == source_tree(context, records)
                counts['genuine_prefix_roots'] += 1
            exact_witness = Evidence(records, tuple(advice(actual)))
            assert verify(genuine, exact_witness)[0] == candidate.genuine_rows
            try:
                verify(forged, exact_witness)
            except ValueError as error:
                assert str(error) == 'local catalog correspondence'
                counts['exact_relation_rejections'] += 1
            else:
                raise AssertionError('exact routing accepted the false catalog')
            tree = build_tree(context, DOMAIN, rows)

            class AlternateRaw:
                values = {first + i: raw.hex() for i, raw in enumerate(candidate.replacement_records)}

            for ordinal in candidate.changed_ordinals:
                index = ordinal - first
                assert records[index] != candidate.replacement_records[index]
                keys = sorted(map(key_for, labels(records[index])))
                assert keys
                for key in keys:
                    for latest in (False, True):
                        packet = make_window(tree, rows, key, ordinal, ordinal + 1, AlternateRaw(), latest)
                        answer = verify_window(forged, key, ordinal, ordinal + 1, packet, latest)
                        assert answer == ((ordinal, candidate.replacement_records[index]),)
                        assert answer != ((ordinal, records[index]),)
                        counts['wrong_latest_answers' if latest else 'wrong_range_answers'] += 1
                counts['changed_rows'] += len(keys)
            counts['changed_records'] += len(candidate.changed_ordinals)
            counts['honest_relations'] += 1
            counts['accepted_false_relations'] += 1
            counts['profiles'] += 1
            last = profile, candidate

    profile, candidate = last
    statement, witness = candidate.forged, candidate.witness
    for altered in (replace(statement, raw_bytes=statement.raw_bytes + 1),
                    replace(statement, count=statement.count + 1),
                    replace(statement, source_roots=('0' * 64,) + statement.source_roots[1:]),
                    replace(statement, root='0' * 64), replace(statement, context='other')):
        counts['malformed_rejections'] += rejected(lambda: check_weak_relation(profile, altered, witness))
    for records in (witness.records[:-1], witness.records + (b'',),
                    (witness.records[0] + b'!',) + witness.records[1:]):
        counts['malformed_rejections'] += rejected(
            lambda: check_weak_relation(profile, statement, replace(witness, records=records)))
    for rows in (witness.rows[:-1], witness.rows + (witness.rows[-1],), tuple(reversed(witness.rows)),
                 (witness.rows[0],) + witness.rows[:-1]):
        counts['malformed_rejections'] += rejected(
            lambda: check_weak_relation(profile, statement, replace(witness, rows=rows)))
    k, i, value = witness.rows[0]
    for row in ((True, i, value), (-1, i, value), (1 << 256, i, value),
                (k, statement.first - 1, value), (k, statement.stop, value),
                (k, True, value), (k, i, 'bad'), (k, i, 'g' * 64), [k, i, value]):
        counts['malformed_rejections'] += rejected(lambda: check_weak_relation(
            profile, statement, replace(witness, rows=(row,) + witness.rows[1:])))
    # Satisfy count/order/root checks while deliberately violating only the sum.
    left = row_sum(profile, statement.context, statement.first, statement.stop, candidate.genuine_rows)
    for number in range(256):
        row = (k, i, f'{number:064x}')
        altered_rows = (row,) + witness.rows[1:]
        if row_sum(profile, statement.context, statement.first, statement.stop, altered_rows) != left:
            altered = replace(statement, root=build_tree(statement.context, DOMAIN, altered_rows).root)
            try:
                check_weak_relation(profile, altered, replace(witness, rows=altered_rows))
            except ValueError as error:
                assert str(error) == 'set fingerprint mismatch'
                counts['malformed_rejections'] += 1
            else:
                raise AssertionError('unchecked vector sum')
            break
    else:
        raise AssertionError('no distinct fingerprint in fixture')
    empty_context, raw = 'set-negative/empty-catalog', (b'|no-keys',)
    values, roots, work = source_projection(empty_context, 0, 1, raw)
    empty = Statement(empty_context, 0, 1, work['raw_bytes'], 0, roots,
                      build_tree(empty_context, DOMAIN, ()).root)
    assert check_weak_relation(profile, empty, SetWitness(raw, ()))[0] == ()
    counts['honest_relations'] += 1
    small = ToyProfile(1, 1)
    for records, replacements in (((b'a|0', b'a|0'), ((0, b'a|1'),)),
                                  ((b'a|0', b'a|0'), ((0, b'a|1'), (0, b'a|1'))),
                                  ((b'a|0', b'a|0'), ((0, b'b|1'), (1, b'a|1'))),
                                  ((b'a|0', b'a|0'), ((0, b'a|00'), (1, b'a|1'))),
                                  ((b'|00', b'|00'), ((0, b'|11'), (1, b'|11')))):
        counts['malformed_rejections'] += rejected(
            lambda: forge_catalog(small, 'bad-pair', 0, records, replacements))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
