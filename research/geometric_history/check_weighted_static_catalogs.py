"""Weighted catalog retention, complete old queries, and fixed-source attacks."""

from collections import Counter
from dataclasses import replace
from fractions import Fraction
import gc
import json
from unittest.mock import patch
import weakref

from .certified_history import chronicle_bridge
from .check_streamed_primitives import OnePass, rejected
from .counted_history import key_for
from .static_raw_catalog import Evidence, verify
from .weighted_static_catalogs import Archive, verify_query


class Checker:
    def __init__(self):
        self.accepted = self.accepted_bytes = self.accepted_incidences = 0

    def __call__(self, statement, evidence):
        if type(evidence) is not Evidence:
            return False
        values, work = verify(statement, replace(evidence, records=OnePass(evidence.records),
                                                 controls=OnePass(evidence.controls)))
        self.accepted += 1
        self.accepted_bytes += work['raw_bytes']
        self.accepted_incidences += len(values)
        return True


class ReadGuard:
    def __init__(self, values, allowed=None):
        self.values, self.allowed, self.reads = values, allowed, 0

    def __len__(self):
        return len(self.values)

    def __iter__(self):
        raise AssertionError('query scanned raw source')

    def __getitem__(self, index):
        assert type(index) is int and 0 <= index < len(self.values), 'query sliced raw source'
        assert self.allowed is None or index in self.allowed, 'read a losing candidate payload'
        self.reads += 1
        return self.values[index]


def accepted(archive, records, checker):
    pending = archive.prepare(records)
    archive.commit(pending, pending.evidence if records else None, checker)


def exercise(blocks, counts):
    archive, checker = Archive(), Checker()
    context = archive.states[0].context
    raw, refs, saved_covers = [], [], [()]
    for records in blocks:
        before = (tuple(archive.states), tuple(archive.heads), len(archive.raw.values),
                  tuple(archive.catalogs), dict(archive.pins))
        pending = archive.prepare(records)
        assert before == (tuple(archive.states), tuple(archive.heads), len(archive.raw.values),
                          tuple(archive.catalogs), dict(archive.pins))
        if records:
            counts['rejections'] += rejected(lambda: archive.commit(pending, pending.evidence,
                                                                    lambda *args: False))
            assert before == (tuple(archive.states), tuple(archive.heads), len(archive.raw.values),
                              tuple(archive.catalogs), dict(archive.pins))
            refs.append(weakref.ref(pending.catalog.tree))
        archive.commit(pending, pending.evidence if records else None, checker)
        counts['rejections'] += rejected(lambda: archive.commit(pending, pending.evidence, checker))
        raw.extend(records)
        saved_covers.append(archive.cover(len(saved_covers)))
        for at, previous in enumerate(saved_covers):
            assert archive.cover(at) == previous
        expected_pins = Counter(i for at in archive.bands.values() for i in archive.ids(at))
        assert archive.pins == expected_pins and set(archive.catalogs) == set(expected_pins)
        population = sum(len(c.values) for c in archive.catalogs.values())
        bound = sum(archive.states[at].incidences for at in archive.bands.values())
        assert population <= bound < 4 * archive.states[-1].mass
        assert len(expected_pins) <= archive.states[-1].mass.bit_length() ** 2
        counts['retention_checks'] += 1
        counts['publications'] += 1
        del pending
    gc.collect()
    erased = sum(ref() is None for ref in refs)
    assert erased == archive.deleted_catalogs and erased > 0
    counts['erased_catalog_trees'] += erased
    assert set(vars(archive)) == {'states', 'heads', 'nodes', 'raw', 'catalogs', 'pins',
                                 'bands', 'deleted_catalogs'}
    # Check the NEW conditional exponent substitution on actual nonuniform
    # jobs. These are exact algebraic sums, not timings or a prover execution.
    total = archive.states[-1].mass - 1
    h = archive.states[-1].mass.bit_length()
    log_c = (total * h + 2).bit_length()
    quadratic, envelope = Fraction(0), Fraction(0)
    for node in archive.nodes:
        s = node.certified.statement
        m, p = s.new.mass - s.old.mass, s.new.mass
        quadratic += Fraction(m * m, p)
        c = m * h
        envelope += (c + Fraction(c * c, p)) * log_c ** 2
    assert quadratic <= 24 * total
    assert envelope <= 27 * total * h ** 2 * log_c ** 2
    counts['weighted_work_checks'] += 1

    indexed = []
    for record in raw:
        prefix = record.partition(b'|')[0]
        indexed.append({key_for(label) for label in prefix.split(b',')} if prefix else set())
    guard = ReadGuard(archive.raw.values)
    archive.raw.values = guard
    samples = {}

    def forbidden(*args, **kwargs):
        raise AssertionError('query rebuilt a discarded catalog')

    with patch.object(Archive, 'prepare', forbidden):
        for publication, old in enumerate(archive.states):
            n = old.raw_count
            for key in map(key_for, (b'a', b'b', b'late', b'0', b'missing')):
                for start, stop in sorted({(0, n), (0, 0), (n, n), (n // 2, n)}):
                    expected = tuple((i, raw[i]) for i in range(start, stop) if key in indexed[i])
                    for latest in (False, True):
                        reads = guard.reads
                        packet = archive.query(publication, key, start, stop, latest)
                        used = guard.reads - reads
                        assert used == (int(bool(expected)) if latest else len(expected))
                        before = checker.accepted
                        answer, pieces = verify_query(context, old.pin(), key, start, stop,
                                                      packet, checker, latest)
                        assert answer == (expected[-1:] if latest else expected)
                        assert checker.accepted - before == pieces <= 2 * old.mass.bit_length()
                        counts['latest_queries' if latest else 'range_queries'] += 1
                        if packet.old == packet.anchor and n:
                            assert pieces > 0 and packet.anchor_cover is None
                            samples.setdefault('same', (key, start, stop, latest, packet))
                        elif packet.old != packet.anchor:
                            samples.setdefault('later', (key, start, stop, latest, packet))
                        if answer:
                            samples.setdefault('output', (key, start, stop, latest, packet))

    key, start, stop, latest, packet = samples['same']

    def bad(changed):
        counts['rejections'] += rejected(lambda: verify_query(context, packet.old.pin(), key, start, stop,
                                                              changed, checker, latest))

    bad(replace(packet, old_cover=()))
    bad(replace(packet, bridge=()))
    bad(replace(packet, old_cover=(replace(packet.old_cover[0], proof=None),) + packet.old_cover[1:]))
    key, start, stop, latest, packet = samples['later']
    bad(replace(packet, anchor_cover=None))
    wrong = replace(packet.anchor, raw_bytes=packet.anchor.raw_bytes + 1)
    tail = packet.anchor_cover[-1]
    changed = replace(tail, statement=replace(tail.statement, new=wrong))
    bad(replace(packet, anchor=wrong, anchor_cover=packet.anchor_cover[:-1] + (changed,)))
    key, start, stop, latest, packet = samples['output']
    bad(replace(packet, windows=()))
    at = next(i for i, w in enumerate(packet.windows) if w is not None and w.payloads)
    window = packet.windows[at]
    changed = replace(window, payloads=(window.payloads[0] + b'!',) + window.payloads[1:])
    bad(replace(packet, windows=packet.windows[:at] + (changed,) + packet.windows[at + 1:]))
    bad(replace(packet, windows=packet.windows[:at] + (None,) + packet.windows[at + 1:]))
    archive.raw.values = guard.values
    counts['accepted_certificate_checks'] += checker.accepted
    counts['accepted_certificate_raw_bytes'] += checker.accepted_bytes
    counts['accepted_certificate_incidences'] += checker.accepted_incidences


def fork_attack(counts):
    original, fork, checker = Archive(), Archive(), Checker()
    for records in ((b'',), (b'a|one',)):
        accepted(original, records, checker)
    for records in ((b'',), (b'b|one',), (b'',)):
        accepted(fork, records, checker)
    old = original.states[-1]
    key, start, stop = key_for(b'a'), 0, old.raw_count
    packet = fork.query(len(fork.states) - 1, key, start, stop)
    changed = replace(packet, old=old, old_cover=original.cover(len(original.states) - 1),
                      anchor_cover=fork.cover(len(fork.states) - 1),
                      bridge=chronicle_bridge(fork.raw, old.raw_count, packet.anchor.raw_count))
    try:
        verify_query(old.context, old.pin(), key, start, stop, changed, checker)
    except ValueError as error:
        assert str(error) == 'old prefix root'
        counts['valid_fork_rejections'] += 1
    else:
        raise AssertionError('different valid source branch accepted')


def winner_bytes(counts):
    archive, checker = Archive(), Checker()
    large, small = b'a|' + b'X' * 8192, b'a|s'
    accepted(archive, (large,), checker)
    accepted(archive, (small,), checker)
    assert len(archive.ids(2)) == 2
    archive.raw.values = ReadGuard(archive.raw.values, allowed={1})
    state, key = archive.states[2], key_for(b'a')
    packet = archive.query(2, key, 0, 2, latest=True)
    assert archive.raw.values.reads == 1 and packet.winner_payload == small
    assert all(not window.payloads for window in packet.windows)
    answer, _ = verify_query(state.context, state.pin(), key, 0, 2, packet, checker, latest=True)
    assert answer == ((1, small),)
    counts['rejections'] += rejected(lambda: verify_query(state.context, state.pin(), key, 0, 2,
                            replace(packet, winner_payload=large), checker, latest=True))
    counts['winner_only_queries'] += 1


def main():
    counts = dict(publications=0, retention_checks=0, erased_catalog_trees=0,
                  range_queries=0, latest_queries=0, rejections=0, weighted_work_checks=0,
                  accepted_certificate_checks=0, accepted_certificate_raw_bytes=0,
                  accepted_certificate_incidences=0, valid_fork_rejections=0, winner_only_queries=0)
    blocks = [(), (b'',), (b'a|one',), (b'|none',), (b'a,b,a|two',), (),
              (b'late|' + b'x' * 1025,), (b','.join(str(i).encode() for i in range(35)) + b'|wide',)]
    blocks += [(b'a|' + str(i).encode(),) for i in range(21)]
    blocks += [(), (b'a,b|end', b''), ()]
    exercise(blocks, counts)
    exercise([()] + [(b'',)] * 20 + [(b'a|x',)] * 25 + [()], counts)
    fork_attack(counts)
    winner_bytes(counts)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
