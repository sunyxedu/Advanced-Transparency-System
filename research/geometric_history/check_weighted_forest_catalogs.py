"""Complete historical queries and acceptance checks for local source forests."""

from collections import Counter
from dataclasses import replace
import gc
import json
from unittest.mock import patch
import weakref

from .certified_history import chronicle_bridge
from .check_forest_raw_catalog import source_tree
from .check_streamed_primitives import OnePass, rejected
from .check_weighted_static_catalogs import ReadGuard
from .counted_history import key_for
from .forest_raw_catalog import Evidence, prepare, verify
from .weighted_forest_catalogs import Archive, verify_cover, verify_query
from .weighted_static_catalogs import Catalog


class Checker:
    def __init__(self):
        self.accepted = self.raw_bytes = self.incidences = 0

    def __call__(self, statement, evidence):
        if type(evidence) is not Evidence:
            return False
        answer, work = verify(statement, Evidence(OnePass(evidence.records), OnePass(evidence.controls)))
        self.accepted += 1
        self.raw_bytes += work['raw_bytes']
        self.incidences += len(answer)
        return True


def accepted(archive, records, checker):
    pending = archive.prepare(records)
    archive.commit(pending, pending.evidence, checker)


def snapshot(archive):
    return (tuple(archive.states), tuple(archive.heads), len(archive.nodes), len(archive.raw.values),
            tuple(archive.catalogs), dict(archive.pins), archive.deleted_catalogs)


def exercise(blocks, counts):
    archive, checker, raw, refs, saved = Archive(), Checker(), [], [], [()]
    context = archive.states[0].context
    for records in blocks:
        before = snapshot(archive)
        pending = archive.prepare(records)
        assert snapshot(archive) == before
        if records:
            counts['rejections'] += rejected(lambda: archive.commit(pending, pending.evidence,
                                                                    lambda *args: False))
            assert snapshot(archive) == before
            refs.append(weakref.ref(pending.catalog.tree))
        archive.commit(pending, pending.evidence, checker)
        counts['rejections'] += rejected(lambda: archive.commit(pending, pending.evidence, checker))
        raw.extend(records)
        current = archive.states[-1]
        assert current.raw_root == source_tree(context, raw)
        assert current.raw_bytes == sum(map(len, raw))
        saved.append(archive.cover(len(saved)))
        for publication, cover in enumerate(saved):
            assert archive.cover(publication) == cover
            assert verify_cover(archive.states[publication], cover, checker) == len(cover)
        pins = Counter(i for at in archive.bands.values() for i in archive.ids(at))
        assert archive.pins == pins and set(archive.catalogs) == set(pins)
        population = sum(len(c.values) for c in archive.catalogs.values())
        assert population <= sum(archive.states[at].incidences for at in archive.bands.values()) < 4 * current.mass
        assert len(pins) <= current.mass.bit_length() ** 2
        counts['retention_checks'] += 1
        counts['publications'] += 1
        del pending
    gc.collect()
    erased = sum(ref() is None for ref in refs)
    assert erased == archive.deleted_catalogs and erased > 0
    counts['erased_catalog_trees'] += erased
    assert set(vars(archive)) == {'states', 'heads', 'nodes', 'raw', 'catalogs', 'pins',
                                 'bands', 'deleted_catalogs'}
    mass, bands, roots = archive.states[-1].mass - 1, Counter(), 0
    for node in archive.nodes:
        statement = node.certified.statement
        bands[statement.mass.bit_length() - 1] += 1
        roots += len(statement.source_roots)
    assert all(number * (1 << rank) <= 2 * mass for rank, number in bands.items())
    assert roots <= 24 * mass
    counts['retained_certificate_source_roots'] += roots

    keys = []
    for record in raw:
        prefix = record.partition(b'|')[0]
        keys.append({key_for(x) for x in prefix.split(b',')} if prefix else set())
    guard = ReadGuard(archive.raw.values)
    archive.raw.values = guard
    examples = {}

    def forbidden(*args, **kwargs):
        raise AssertionError('historical query rebuilt an index')

    with patch.object(Archive, 'prepare', forbidden):
        for publication, old in enumerate(archive.states):
            n = old.raw_count
            for key in map(key_for, (b'a', b'b', b'late', b'missing')):
                for start, stop in sorted({(0, n), (0, 0), (n, n), (n // 2, n)}):
                    wanted = tuple((i, raw[i]) for i in range(start, stop) if key in keys[i])
                    for latest in (False, True):
                        before_reads, before_checks = guard.reads, checker.accepted
                        packet = archive.query(publication, key, start, stop, latest)
                        assert guard.reads - before_reads == (int(bool(wanted)) if latest else len(wanted))
                        answer, pieces = verify_query(context, old.pin(), key, start, stop,
                                                      packet, checker, latest)
                        assert answer == (wanted[-1:] if latest else wanted)
                        assert checker.accepted - before_checks == pieces <= 2 * old.mass.bit_length()
                        counts['latest_queries' if latest else 'range_queries'] += 1
                        if old.raw_count and old == packet.anchor:
                            assert pieces > 0 and packet.anchor_cover is None
                            examples.setdefault('same', (key, start, stop, latest, packet))
                        if old != packet.anchor:
                            examples.setdefault('later', (key, start, stop, latest, packet))
                        if answer and not latest:
                            examples.setdefault('output', (key, start, stop, latest, packet))
    key, start, stop, latest, packet = examples['same']

    def bad(changed):
        counts['rejections'] += rejected(lambda: verify_query(context, packet.old.pin(), key, start, stop,
                                                              changed, checker, latest))

    bad(replace(packet, old_cover=()))
    bad(replace(packet, old_cover=(replace(packet.old_cover[0], proof=None),) + packet.old_cover[1:]))
    tail = packet.old_cover[-1]
    changed = replace(tail.statement, raw_bytes=tail.statement.raw_bytes + 1)
    bad(replace(packet, old_cover=packet.old_cover[:-1] + (replace(tail, statement=changed),)))
    changed = replace(tail.statement, source_roots=('0' * 64,) + tail.statement.source_roots[1:])
    bad(replace(packet, old_cover=packet.old_cover[:-1] + (replace(tail, statement=changed),)))
    counts['rejections'] += rejected(lambda: verify_cover(replace(packet.old, incidences=packet.old.incidences + 1),
                                                        packet.old_cover, checker))
    key, start, stop, latest, packet = examples['later']
    bad(replace(packet, anchor_cover=None))
    bad(replace(packet, anchor=replace(packet.anchor, raw_bytes=packet.anchor.raw_bytes + 1)))
    key, start, stop, latest, packet = examples['output']
    at = next(i for i, window in enumerate(packet.windows) if window is not None and window.payloads)
    window = packet.windows[at]
    bad(replace(packet, windows=()))
    changed = replace(window, payloads=(window.payloads[0] + b'!',) + window.payloads[1:])
    bad(replace(packet, windows=packet.windows[:at] + (changed,) + packet.windows[at + 1:]))
    bad(replace(packet, windows=packet.windows[:at] + (None,) + packet.windows[at + 1:]))
    archive.raw.values = guard.values
    # Header splicing and framing remain invalid even with independently valid certificates.
    full = archive.cover(len(archive.states) - 1)
    counts['rejections'] += rejected(lambda: verify_cover(archive.states[-1], full + full[-1:], checker))
    counts['rejections'] += rejected(lambda: verify_cover(replace(archive.states[0], raw_bytes=1), (), checker))
    changed = replace(full[0].statement, context=context + '/wrong')
    counts['rejections'] += rejected(lambda: verify_cover(archive.states[-1],
                                                        (replace(full[0], statement=changed),) + full[1:], checker))
    item = next(node.certified for node in archive.nodes
                if len(node.certified.statement.source_roots) > 1
                and len(set(node.certified.statement.source_roots)) > 1)
    roots = item.statement.source_roots
    position = next(i for i, root in enumerate(roots) if root != roots[0])
    reordered = list(roots)
    reordered[0], reordered[position] = reordered[position], reordered[0]
    changed = replace(item.statement, source_roots=tuple(reordered))
    counts['rejections'] += rejected(lambda: verify(changed, item.proof))
    counts['accepted_certificate_checks'] += checker.accepted
    counts['accepted_certificate_raw_bytes'] += checker.raw_bytes
    counts['accepted_certificate_incidences'] += checker.incidences


def publisher_fork(counts):
    archive, checker = Archive(), Checker()
    accepted(archive, (b'|' + b'x' * 256,), checker)
    pending = archive.prepare((b'a|same',))
    assert pending.statement.first == 1
    statement, evidence, values, tree = prepare(archive.states[0].context, 1, (b'b|same',))
    assert checker(statement, evidence) is True  # Independently valid certificate.
    forged = replace(pending, statement=statement, evidence=evidence, catalog=Catalog(values, tree))
    before = snapshot(archive)
    try:
        archive.commit(forged, evidence, checker)
    except ValueError as error:
        assert str(error) == 'publisher interval source binding'
        counts['publisher_fork_rejections'] += 1
    else:
        raise AssertionError('unrelated certified interval published')
    assert snapshot(archive) == before
    archive.commit(pending, pending.evidence, checker)


def historical_fork(counts):
    original, fork, checker = Archive(), Archive(), Checker()
    for records in ((b'',), (b'a|one',)):
        accepted(original, records, checker)
    for records in ((b'',), (b'b|one',), (b'',)):
        accepted(fork, records, checker)
    old, key = original.states[-1], key_for(b'a')
    packet = fork.query(len(fork.states) - 1, key, 0, old.raw_count)
    changed = replace(packet, old=old, old_cover=original.cover(len(original.states) - 1),
                      anchor_cover=fork.cover(len(fork.states) - 1),
                      bridge=chronicle_bridge(fork.raw, old.raw_count, packet.anchor.raw_count))
    try:
        verify_query(old.context, old.pin(), key, 0, old.raw_count, changed, checker)
    except ValueError as error:
        assert str(error) == 'old prefix root'
        counts['historical_fork_rejections'] += 1
    else:
        raise AssertionError('different valid history accepted')


def winner_only(counts):
    archive, checker = Archive(), Checker()
    accepted(archive, (b'a|' + b'x' * 8192,), checker)
    accepted(archive, (b'a|y',), checker)
    assert len(archive.ids(2)) == 2
    archive.raw.values = ReadGuard(archive.raw.values, {1})
    old, key = archive.states[-1], key_for(b'a')
    packet = archive.query(2, key, 0, 2, True)
    assert archive.raw.values.reads == 1
    answer, _ = verify_query(old.context, old.pin(), key, 0, 2, packet, checker, True)
    assert answer == ((1, b'a|y'),)
    counts['winner_only_queries'] += 1


def main():
    counts = dict(publications=0, retention_checks=0, erased_catalog_trees=0,
                  retained_certificate_source_roots=0, range_queries=0, latest_queries=0,
                  rejections=0, publisher_fork_rejections=0, historical_fork_rejections=0,
                  winner_only_queries=0, accepted_certificate_checks=0,
                  accepted_certificate_raw_bytes=0, accepted_certificate_incidences=0)
    dense = [()] + [((b'a,b,a|x', b'', b'|zero', b'b|long', b'a|x')[i % 5],) for i in range(38)]
    dense += [(), (b'late|end',), ()]
    weighted = [(b'|'+b'x'*127,), ()]
    for i in range(22):
        labels = b','.join(str(j).encode() for j in range(1 + i % 9))
        weighted.append((labels + b'|' + b'x'*(i % 17), b'a,a,b|x') if i % 3 else (b'',))
        if i % 5 == 0:
            weighted.append(())
    weighted += [(b'late,a|' + b'y'*300,), (b'a|z',), ()]
    exercise(dense, counts)
    exercise(weighted, counts)
    publisher_fork(counts)
    historical_fork(counts)
    winner_only(counts)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
