"""Recreate all original shard siblings from paid codewords and verify genuine old Go/Sabre semantic requests."""

import argparse
from hashlib import sha256
import json
from random import Random

from check_coded_native_archive import OUT, fresh
from coded_event_clock import EventClock
from coded_native_archive import Archive, Input, LevelSamples, LivePairs, LiveRankPairs
from packed_digit_runs import require


def banks(source, live, rankpairs, updates, queries):
    clock = EventClock(source, updates)
    reports, lookup = {}, {}
    metadata = None
    for cross in (False, True):
        baseline = Archive(source, cross_time=cross)
        physical = baseline.values_wire()
        encoder = rankpairs if cross else live
        assert all(tuple(encoder.words.get(s, ())) == v for s, v in baseline.data.items())
        view = Archive.reopen(clock, source.combine, physical, cross_time=cross)
        assert view.words == baseline.words and view.seed_count == baseline.seed_count
        if physical:
            try:
                Archive.reopen(clock, source.combine, physical[:-1], cross_time=cross)
            except ValueError:
                pass
            else:
                raise AssertionError("short coded bank accepted")
            damaged = bytearray(physical)
            for p in range(0, len(damaged), 32):
                damaged[p] ^= 1
            wrong = Archive.reopen(clock, source.combine, bytes(damaged), cross_time=cross)
            for slot, t in queries:
                try:
                    wrong.proof(slot, t)
                except ValueError:
                    break
            else:
                raise AssertionError("damaged bank never rejected by an actual old root")
        stats, other, work, weighted = [], 0, 0, 0
        for i, t in queries:
            emitted, measurement = view.proof(i, t)
            assert emitted == source.ordinary(i, t)
            stats.append(measurement["generator_joins"])
            other += measurement["other_dates"]
            work += measurement["codeword_reads"]
            weighted += measurement["checked_joins"]
        label = "all_dates" if cross else "contemporaneous"
        reports[label] = dict(digests=view.words, bytes=len(physical), SHA256=sha256(physical).hexdigest(),
                              genie_seeds=view.seed_count, queries=len(stats), total_generator_joins=sum(stats),
                              maximum_generator_joins=max(stats, default=0), cross_date_reads=other,
                              codeword_reads=work, receiver_hashes=weighted)
        metadata = dict(literal_interior_digests=view.literal_words, literal_payload_bytes=32 * view.literal_words,
                        dense_version_clock_bytes=len(baseline.clock_wire()), packed_version_clock_bytes=len(clock.wire()),
                        primitive_heads_and_leaf_versions=sum(len(v) for v in clock.free_versions.values()),
                        source_coordinates=sum(map(len, updates)), releases=clock.horizon)
        lookup[label] = view
    control = []
    for radius in (-1, 0, 1, 2, 3):
        sample = LevelSamples(source, radius)
        measured = []
        for i, t in queries:
            normal, cost = sample.proof(i, t)
            assert normal == source.ordinary(i, t)
            measured.append(cost)
        control.append(dict(radius=radius, digests=sample.words, bytes=32 * sample.words,
                            maximum_offpath_hashes=max(measured, default=0), total_offpath_hashes=sum(measured)))
    return dict(metadata=metadata, coded=reports, ordinary_sampled=control), lookup


def reversals():
    rng = Random(524)
    report = []
    for bits in (3, 5, 8):
        width = 1 << bits
        updates = [[int(format(i % width, f"0{bits}b")[::-1], 2)] for i in range(3 * width)]
        source = Input([fresh(i, 0) for i in range(width)])
        live, ranked = LivePairs(), LiveRankPairs()
        for bank in (live, ranked):
            bank.update(source)
        for t, slots in enumerate(updates, 1):
            source.append({p: fresh(p, t) for p in slots})
            live.update(source)
            ranked.update(source)
        queries = [(rng.randrange(width), t) for t in range(len(updates) + 1)]
        queries.extend((rng.randrange(width), rng.randrange(len(updates) + 1)) for _ in range(400))
        result, _ = banks(source, live, ranked, updates, queries)
        assert result["coded"]["all_dates"]["maximum_generator_joins"] <= 2 * bits
        assert result["coded"]["all_dates"]["digests"] * 2 == result["metadata"]["literal_interior_digests"]
        result.update(width=width)
        report.append(result)
    return report


def real(case):
    from check_cochange_source import data
    from check_shared_window_service import wanted
    from check_temporal_subroot_source import bind_views, context, enrollment, source_projection
    from ct_balance_log import route
    from ct_cold_disclosure import TreeHash
    from temporal_subroot_history import read
    size = 144 if case == "go" else 464
    capacity = 128 if case == "go" else 512
    service, original, receipt = data(case, size)
    wire = enrollment(service, original, receipt)
    issuer, catalogue, sizes, _, _, occurrences = source_projection(service.trust, service.host, service.notes,
                                                                  wire, capacity, 1, 0, 0)
    public = set(node.root for node in catalogue.levels.values())
    def leaves(date):
        _, _, roots = catalogue.snapshots[date]
        assert len(roots) == 1
        layer = roots
        while layer[0].left is not None:
            layer = [child for root in layer for child in (root.left, root.right)]
        return [v.root for v in layer]
    combine = lambda a, b: sha256(b"TSHfork1" + a + b).digest()
    current = leaves(0)
    native = Input(current, combine=combine, public=public)
    live, ranked = LivePairs(), LiveRankPairs()
    updates = []
    for bank in (live, ranked):
        bank.update(native)
    for t in range(1, len(sizes)):
        after = leaves(t)
        changed = {i: v for i, v in enumerate(after) if current[i] != v}
        assert native.append(changed) == catalogue.snapshots[t][2][0].root
        live.update(native)
        ranked.update(native)
        updates.append(sorted(changed))
        current = after
    queries = [(i, t) for t in range(len(sizes)) for i in range(capacity)]
    report, decoders = banks(native, live, ranked, updates, queries)
    real_q = service.requests["ordinary"][::67]
    reference = wanted(service, real_q)
    auth = context(service, real_q)
    dates, pins = bind_views(issuer, real_q, *auth)
    checked = negative = positive = 0
    for q, expected in zip(real_q, reference, strict=True):
        date, n, _, name, lo, hi, last, _ = q
        key = route(name)
        body = catalogue.prove(date, key, n, lo, hi, last)
        index = body[0][3][0]
        for dec in decoders.values():
            path, _ = dec.proof(index, date)
            replacement = list(reversed(path))
            require(replacement == body[0][4], "different path than the originally registered dated shard")
            patched = [[*body[0][:4], replacement], *body[1:]]
            recovered = read(catalogue.seal(date), date, sizes[date], key, n, lo, hi, last, patched)
            assert recovered == tuple((p, TreeHash.leaf(v)) for p, v in expected)
        checked += 1
        positive += bool(expected)
        negative += not expected
    report.update(case=case, raw_rows=size, occurrences=occurrences, capacity=capacity,
                  true_original_signed_size=issuer[2], raw_policy=service.trust.policy.hex(),
                  actual_CARRY_sha256=sha256(receipt.read_bytes()).hexdigest(), source_receipt_bytes=receipt.stat().st_size,
                  original_auxiliary_views=len(dates), actual_raw_pins=len(pins), matched_old_queries=checked,
                  positive_windows=positive, empty_windows=negative, raw_sizes=sizes)
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case", choices=("bitreverse", "go", "sabre"))
    args = ap.parse_args()
    result = reversals() if args.case == "bitreverse" else real(args.case)
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT / (args.case + ".json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
