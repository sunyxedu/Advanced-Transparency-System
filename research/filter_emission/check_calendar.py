"""Exact calendar/geometry diagnostics; no timing or cryptographic experiment.

Run: python3 -m research.filter_emission.check_calendar
Optional --raw-reference DIRECTORY bridges to the preserved full raw adapter;
it checks the input family and old proofs, not the new certified-filter log.
"""

import argparse
from collections import defaultdict
from copy import deepcopy
from fractions import Fraction
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random
import sys

from .calendar import (BlockWorkClock, DeadlineMiss, EmissionCalendar,
                       FILTER_FACTOR, FILTER_SLOTS)


def power_ceiling(n: int) -> int:
    return 1 << (n - 1).bit_length()


def check_schedule(level: int, beta: int, rows: int) -> dict:
    calendar = EmissionCalendar(level, beta)
    seen = {}
    maximum = 0
    due_jobs = 0
    for cut in range(1, rows + 1):
        before = calendar.state()
        assert calendar.state() == before  # Read-only stop/checkpoint operation.
        emitted = calendar.step()
        assert emitted[0].label == ("token", cut - 1, 1, None)
        assert 1 <= len(emitted) <= FILTER_SLOTS + 1
        maximum = max(maximum, len(emitted))
        for item in emitted:
            assert item.ordinal == len(seen) and item.row_cut == cut
            assert item.label not in seen
            seen[item.label] = item
            if item.kind != "token":
                assert item.start % item.span == 0
                assert item.start + 3 * item.span < cut <= item.start + 4 * item.span
                count = (FILTER_FACTOR * item.span + beta - 1) // beta
                if item.kind == "block":
                    assert 0 <= item.block < count
                    desc = seen[("descriptor", item.start, item.span, None)]
                    assert desc.ordinal < item.ordinal
                    if item.block:
                        prior = seen[("block", item.start, item.span, item.block - 1)]
                        assert prior.ordinal < item.ordinal
        assert cut <= calendar.objects <= (FILTER_SLOTS + 1) * cut
        assert len(calendar.state()[3]) <= level + 1

        # Independent deadline oracle: enumerate every interval due at THIS cut,
        # without using the scheduler's heap, cursor, or release procedure.
        for ell in range(level + 1):
            span = 1 << ell
            start = cut - 4 * span
            if start < 0 or start % span:
                continue
            due_jobs += 1
            assert ("descriptor", start, span, None) in seen
            for block in range((FILTER_FACTOR * span + beta - 1) // beta):
                assert ("block", start, span, block) in seen

    # Old stops are checked against the later retained emission table.
    old_objects = 0
    for stop in sorted({1, 4, rows // 3, rows // 2, rows}):
        if not 0 < stop <= rows:
            continue
        for ell in range(level + 1):
            span = 1 << ell
            for start in range(0, max(0, stop - 9 * span + 1), span):
                labels = [("descriptor", start, span, None)]
                labels += [("block", start, span, j)
                           for j in range((FILTER_FACTOR * span + beta - 1) // beta)]
                for label in labels:
                    assert seen[label].row_cut <= stop
                    old_objects += 1
    return dict(level=level, beta=beta, rows=rows, objects=calendar.objects,
                max_objects_per_row=maximum, due_jobs=due_jobs,
                old_stop_objects_checked=old_objects)


def check_work_clocks() -> dict:
    emissions = service = decisions = old_pairs = 0
    for block_size in (1, 2, 8, 64, 256):
        for work in (0, 1, 7, 256):
            calendar = EmissionCalendar(7, 32)
            clock = BlockWorkClock(block_size, work)
            done = []
            for _ in range(257):
                items = calendar.step()
                row_work = 0
                for _ in items:
                    used, decision = clock.advance()
                    assert used <= clock.quantum
                    row_work += used
                    emissions += 1
                    if decision is not None:
                        assert decision.block == len(done)
                        assert decision.eligible_at == clock.objects
                        assert decision.work_spent == work
                        done.append(decision)
                    g = clock.objects
                    complete = max(0, g // block_size - 1)
                    active = min(work, (g % block_size) * clock.quantum) if g >= block_size else 0
                    assert clock.total_work == complete * work + active
                    assert len(done) == complete
                assert row_work <= (FILTER_SLOTS + 1) * clock.quantum
                service += row_work
            decisions += len(done)
            original = clock.state()
            for old_count in range(1, 129):
                for ordinal in range(old_count):
                    eligible = clock.eligible(ordinal, old_count)
                    block = ordinal // block_size
                    assert eligible == ((block + 2) * block_size <= old_count)
                    if not eligible:
                        assert old_count - ordinal < 2 * block_size
                    old_pairs += 1
            assert clock.state() == original
    return dict(emissions_serviced=emissions, abstract_work=service,
                due_decisions=decisions, old_cut_ordinal_pairs=old_pairs)


def check_separated_windows() -> list[dict]:
    results = []
    for exponent in (8, 10, 12):
        cut = 1 << exponent
        calendar = EmissionCalendar(exponent, power_ceiling(max(32, exponent + 1)))
        objects = defaultdict(list)
        for _ in range(cut):
            for item in calendar.step():
                if item.kind != "token":
                    objects[item.start, item.span].append(item)
        for block_size in (1, 2, 8, 32, 64):
            groups = []
            span = block_size
            while span <= cut // 32:
                start = cut - 16 * span
                assert start % (2 * span) == 0
                assert start + 9 * span <= cut < start + 18 * span
                assert start >= cut // 2
                items = objects[start, span]
                assert items
                block_ids = {item.ordinal // block_size for item in items}
                for item in items:
                    assert cut - 13 * span < item.row_cut <= cut - 12 * span
                    assert (item.ordinal // block_size + 2) * block_size <= calendar.objects
                for old in groups:
                    assert block_ids.isdisjoint(old)
                groups.append(block_ids)
                span *= 2
            expected = max(0, exponent - (block_size.bit_length() - 1) - 4)
            assert len(groups) == expected
            results.append(dict(row_cut=cut, object_cut=calendar.objects,
                                block_size=block_size, separated_intervals=expected))
    return results


def check_hash_marginals() -> list[dict]:
    # Actual odd multiply-shift enumeration on the fixed legal source's late
    # marker-token intervals. This is not a random performance trial.
    results = []
    for exponent in (6, 7, 8, 9):
        cut, width = 1 << exponent, exponent + 6
        modulus = 1 << width
        marginals = []
        span = 1
        while span <= cut // 32:
            start = cut - 16 * span
            output_bits = (FILTER_FACTOR * span).bit_length() - 1
            positive = 0
            for seed in range(1, modulus, 2):
                query = ((seed * 3) % modulus) >> (width - output_bits)
                if any(((seed * (r - 1)) % modulus) >> (width - output_bits) == query
                       for r in range(start, start + span)):
                    positive += 1
            probability = Fraction(positive, modulus // 2)
            assert probability <= Fraction(1, 16)
            marginals.append(probability)
            span *= 2
        distribution = [Fraction(1)]
        for p in marginals:
            following = [Fraction(0)] * (len(distribution) + 1)
            for k, mass in enumerate(distribution):
                following[k] += mass * (1 - p)
                following[k + 1] += mass * p
            distribution = following
        length = len(marginals)
        tail = sum(distribution[(length + 1) // 2:])
        assert tail <= Fraction(1, 1 << length)
        assert sum(distribution) == 1
        results.append(dict(row_cut=cut, word_bits=width,
                            seeds_per_interval=modulus // 2,
                            positive_probabilities=list(map(str, marginals)),
                            product_distribution_tail=str(tail),
                            theorem_tail=str(Fraction(1, 1 << length))))
    return results


def check_frontiers() -> dict:
    subsets = 0
    for size in (1, 2, 4, 8, 16):
        height = size.bit_length() - 1
        for count in range(1, size + 1):
            for chosen in combinations(range(size), count):
                active = set(chosen)
                counts = [len(active)]
                for _ in range(height):
                    active = {x // 2 for x in active}
                    counts.append(len(active))
                predicted = 0 if not height else 2 + sum(counts[1:-1]) - count

                # Independent top-down interval traversal counts only maximal
                # disjoint subtrees that contain no selected leaf.
                def visit(start: int, span: int) -> int:
                    inside = [x for x in chosen if start <= x < start + span]
                    if not inside:
                        return 1
                    if span == 1:
                        return 0
                    return visit(start, span // 2) + visit(start + span // 2, span // 2)

                actual = visit(0, size)
                assert actual == predicted
                ceiling_log_ratio = (size - 1).bit_length() - (count.bit_length() - 1)
                assert actual <= count * (ceiling_log_ratio + 2)
                subsets += 1
    return dict(nonempty_leaf_subsets=subsets, max_tree_leaves=16)


def check_rejections() -> dict:
    bad = [lambda: EmissionCalendar(-1, 1), lambda: EmissionCalendar(True, 2),
           lambda: EmissionCalendar(2, 2), lambda: EmissionCalendar(1, 3),
           lambda: EmissionCalendar(1, 2, -1), lambda: BlockWorkClock(3, 1),
           lambda: BlockWorkClock(2, -1), lambda: BlockWorkClock(True, 2)]
    for request in bad:
        try:
            request()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed public policy accepted")
    small = EmissionCalendar(0, 1, slots=32)
    try:
        for _ in range(4):
            small.step()
    except DeadlineMiss as exc:
        assert exc.cut == exc.deadline == 4 and small.failed
    else:
        raise AssertionError("insufficient emission capacity was not detected")
    try:
        small.step()
    except RuntimeError:
        pass
    else:
        raise AssertionError("failed schedule continued")
    return dict(malformed_policies=len(bad), insufficient_capacity_cut=4)


def raw_token_marginals(tokens: list[int | None], cut: int) -> dict:
    """Exact hash marginals from actual raw-derived tokens at an old cut."""
    assert cut >= 32 and cut & (cut - 1) == 0 and cut <= len(tokens)
    assert 3 not in tokens[:cut]
    width = cut.bit_length() - 1 + 6
    modulus = 1 << width
    probabilities = []
    support_sizes = []
    span = 1
    while span <= cut // 32:
        start = cut - 16 * span
        support = [token for token in tokens[start:start + span] if token is not None]
        assert len(set(support)) == len(support)
        output_bits = (FILTER_FACTOR * span).bit_length() - 1
        positive = 0
        for seed in range(1, modulus, 2):
            query = ((seed * 3) % modulus) >> (width - output_bits)
            if any(((seed * token) % modulus) >> (width - output_bits) == query
                   for token in support):
                positive += 1
        probability = Fraction(positive, modulus // 2)
        assert probability <= Fraction(1, 16)
        probabilities.append(probability)
        support_sizes.append(len(support))
        span *= 2
    masses = [Fraction(1)]
    for probability in probabilities:
        following = [Fraction(0)] * (len(masses) + 1)
        for count, mass in enumerate(masses):
            following[count] += mass * (1 - probability)
            following[count + 1] += mass * probability
        masses = following
    length = len(probabilities)
    tail = sum(masses[(length + 1) // 2:])
    assert sum(masses) == 1 and tail <= Fraction(1, 1 << length)
    return dict(row_cut=cut, word_bits=width, seeds_per_interval=modulus // 2,
                support_sizes=support_sizes, positive_probabilities=list(map(str, probabilities)),
                exact_product_tail=str(tail), theorem_tail=str(Fraction(1, 1 << length)))


def check_raw_fixture(directory: Path, growing_keys: bool = False) -> dict:
    """Optional old-adapter bridge; no new filter/certificate root is tested."""
    sys.path.insert(0, str(directory.resolve()))
    import raw_adapter as adapter

    config = {name: sha256(name.encode()).hexdigest() for name in
              ("mapper_id", "source_id", "source_format", "roster_id")}
    config.update(auditors=4, faults=1, quorum=3)
    if growing_keys:
        config["source_id"] = sha256(b"filter-emission-many-keys-fixture").hexdigest()
    profile = dict(version="uniform-radix-refresh-raw-v1", word_bits=16,
                   count_limit=4095, options=dict(mode="uniform", sigma=8,
                                                  record_bits=256, fingerprint_factor=1))

    def mapper(blob):
        return [label.encode() for label in json.loads(blob)["labels"]]

    producer = adapter.Producer(config, profile, mapper, Random(12112026 + int(growing_keys)))
    replay = adapter.Replay(config, profile, mapper)
    reader = adapter.Reader(config, profile)
    cut = 512 if growing_keys else 128
    raw_count = (cut - 2) // 3 if growing_keys else cut - 4
    labels = ([f"key-{i}" for i in range(raw_count)] if growing_keys else ["anchor"])
    keys = {label: adapter.key_for(config["mapper_id"], label.encode()) for label in labels}
    assert len(set(keys.values())) == len(keys)
    labels.sort(key=keys.__getitem__, reverse=True)
    anchor = labels[0]
    records, checkpoints = [], []
    for i in range(raw_count):
        current = [labels[i]] if growing_keys else ([anchor] if i == 0 else [])
        blob = adapter.canonical(dict(labels=current, payload=i))
        records.append(blob)
        producer.append(blob)
        replay.feed_tapes(deepcopy(producer.drain_tapes()))
        replay.append(bytes(bytearray(blob)))
        if len(producer.index.rows.rows) in (5, 8, 16, 32, 64, 128, 512):
            cp = producer.prepare()
            assert replay.accepts(cp)
            producer.accept(cp)
            checkpoints.append(cp)
    rows = [json.loads(blob) for blob in producer.index.rows.rows]
    assert len(rows) == cut and producer.N == raw_count
    target = rows[3]
    assert target["kind"] == "event" and target["event"]["tag"] == 1
    last, tokens = {}, []
    for ordinal, row in enumerate(rows):
        tokens.append(last.get(row["slot"]))
        last[row["slot"]] = ordinal
    assert 3 not in tokens and last[target["slot"]] == 3
    nonempty = [token for token in tokens if token is not None]
    assert len(set(nonempty)) == len(nonempty)
    repairs = sum(row["kind"] == "repair" for row in rows)
    if growing_keys:
        assert len(last) == raw_count + 2 and repairs == raw_count + 1
        applications = [row for row in rows if row["kind"] == "event" and row["event"]["tag"] == 1]
        assert len({row["key"] for row in applications}) == raw_count
    else:
        assert len(last) == 3 and repairs == 2
        assert all(tokens[r] == r - 1 for r in range(6, cut))
    distributions = [raw_token_marginals(tokens, old) for old in (128, 512) if old <= cut]
    key = keys[anchor]
    expected = (True, dict(event_position=1, raw_position=0,
                          label_ordinal=0, raw=records[0]))
    before = [producer.latest(cp, key) for cp in checkpoints]
    for cp, proof in zip(checkpoints, before):
        assert reader.latest(cp, key, proof) == expected
    producer.detach()
    for cp, proof in zip(checkpoints, before):
        detached = producer.latest(cp, key)
        assert detached == proof and reader.latest(cp, key, detached) == expected
    return dict(growing_keys=growing_keys, raw_records=producer.N,
                assignment_rows=len(rows), distinct_slots=len(last), stable_row=3,
                repairs=repairs, nonempty_tokens=len(nonempty),
                exact_old_cut_hash_distributions=distributions,
                original_checkpoints=len(checkpoints),
                detached_old_proofs=len(checkpoints),
                scope="Old raw adapter validates source shape; no new filter log or signatures executed.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-reference", type=Path)
    parser.add_argument("--raw-only", action="store_true",
                        help="check only the optional preserved raw input fixtures")
    args = parser.parse_args()
    if args.raw_only:
        if args.raw_reference is None:
            parser.error("--raw-only requires --raw-reference")
        result = dict(raw_fixture=check_raw_fixture(args.raw_reference),
                      growing_key_raw_fixture=check_raw_fixture(args.raw_reference, True),
                      performance_experiment=False)
        print(json.dumps(result, indent=2))
        return
    schedules = []
    for level in (0, 1, 2, 3, 4, 7, 8, 10, 12):
        for beta in sorted({power_ceiling(level + 1), 2 * power_ceiling(level + 1), 256}):
            schedules.append(check_schedule(level, beta, 2048 if level >= 7 else 257))
    result = dict(schedules=schedules, work_clocks=check_work_clocks(),
                  separated_windows=check_separated_windows(),
                  hash_marginals=check_hash_marginals(), frontiers=check_frontiers(),
                  rejections=check_rejections(), performance_experiment=False)
    if args.raw_reference is not None:
        result["raw_fixture"] = check_raw_fixture(args.raw_reference)
        result["growing_key_raw_fixture"] = check_raw_fixture(args.raw_reference, True)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
