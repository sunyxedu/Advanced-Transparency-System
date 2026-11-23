"""Compare a two-finger posting cover and the unchanged original grouped MMB on identical historical raw questions."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from tempfile import TemporaryDirectory
from time import process_time
from types import SimpleNamespace

from block_lifetime_archive import Reader, pack_archive
from block_lifetime_source import Pin, Releases, read, read_registered, respond
from check_extended_source_queries import questions
from check_finger_posting import OUT
from check_original_anchor_source import actual
from check_shared_window_service import wanted
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as wire
from finger_cover_source import FingerReleases
from later_cover_directory import Boundary
from margin_source import AREA as MARGIN
from multihead_repair_receiver import best_transport
from original_extension_indexes import build_case
from packed_digit_runs import require
import shared_manifest_source as carry


def detailed(raw, labels, lo, hi):
    return [[p, TreeHash.leaf(raw[p]), sorted({route(k).to_bytes(32, "big") for k in labels[p]})]
            for p in range(lo, hi) if labels[p]]


def original_queries(s, issuer, role):
    emax = len(issuer.views) - 1
    qs = [q for many in (True, False) for q in questions(s, role, many) if q[0] <= emax]
    common = qs[0][3]
    for e in range(1, emax + 1):
        pin = issuer.pin(e)
        m = pin.view.size - 1
        aux = pin.view.mapping if role == "ordinary" else pin.grouped.root
        qs.append([e, m, s.tree.at(m).root, common, max(0, m - 5), m, True, aux])
    for e in range(emax + 1):
        held = issuer.pin(e)
        stop = issuer.pin(min(emax, e + e % 2)).view.size
        earlier = {k for row in s.labels[:held.view.size] for k in row}
        later = {k for row in s.labels[held.view.size:stop] for k in row}
        if later - earlier:
            aux = held.view.mapping if role == "ordinary" else held.grouped.root
            qs.append([e, held.view.size, held.view.raw, min(later - earlier), 0, held.view.size, True, aux])
    return qs


def paired(modes, qs, expected, role, *, registered):
    """Interleave repeated complete producer and reader calls, sharing identical original bytes and outer APIs."""
    timings = {name: [[], []] for name in modes}
    packets = {}
    for iteration in range(3):
        for name in (list(modes) if iteration % 2 == 0 else list(reversed(modes))):
            issuer, data, pins, arc = modes[name]
            start = process_time()
            responses = [respond(arc, data, q, role, covering_epoch=pins[q[0]].cover_epoch) for q in qs]
            timings[name][0].append(process_time() - start)
            start = process_time()
            if registered:
                answers = [read_registered(pins[q[0]].commitment(), pins[q[0]], q, pkt, role)
                           for q, pkt in zip(qs, responses, strict=True)]
            else:
                answers = [read(pins[q[0]], q, pkt, role) for q, pkt in zip(qs, responses, strict=True)]
            timings[name][1].append(process_time() - start)
            require(answers == expected, "different original window contents")
            if name in packets:
                require(responses == packets[name], "nonrepeatable historical proof")
            packets[name] = responses
    result = {}
    for name, bodies in packets.items():
        forks = [len(wire.decode(pkt)[2]) // 112 for pkt in bodies]
        result[name] = dict(actual_bytes=sum(map(len, bodies)), max_bytes=max(map(len, bodies)),
                            compressed_cohort_bytes=len(best_transport(bodies)[0]), generator_cpu=median(timings[name][0]),
                            checker_cpu=median(timings[name][1]), posting_forks=sum(forks), max_posting_forks=max(forks))
    return result, packets


def reread(trust, host, notes, qs, role, recorded, packets, finger, expected_pins):
    """First reader needs only the original profile, real receipts/openings, public questions and received bytes."""
    issuer = FingerReleases(2) if finger else Releases(2, covering=True)
    with TemporaryDirectory() as scratch:
        path = Path(scratch) / "original.receipt"
        for stage in wire.decode(wire.encode(recorded)):
            certificate, signed, opened, *facts = stage
            path.write_bytes(certificate)
            issuer.accept(trust, host, notes, path, signed, opened, *facts)
    output = []
    for q, pkt in zip(qs, packets, strict=True):
        pin = issuer.pin(q[0])
        output.append(read_registered(expected_pins[q[0]], pin, q, pkt, role))
    return output


def small(case):
    cuts = [20, 144, 189] if case == "go" else [16, 128, 464]
    native, finger = Releases(2, covering=True), FingerReleases(2)
    stores = {"native": [], "finger": []}
    stages, old, old_raw = [], [], 0
    for n in cuts:
        if n == 189:
            s = build_case(case, n, folder=MARGIN / "extension")
            epoch = len(s.views["ordinary"]) - 1
            receipt = MARGIN / "extension" / case / str(n) / "published" / str(epoch) / "source.receipt"
            signed = s.signature
        else:
            s, epoch, receipt, signed = actual(case, n)
        manifests = carry.from_binary_job(s.trust, s.ordinary.job()[0])[:epoch]
        opened = carry.encode(manifests)
        incidence = detailed(s.raw, s.labels, old_raw, n)
        common = [receipt.read_bytes(), signed, opened]
        start = process_time()
        native.accept(s.trust, s.host, s.notes, receipt, signed, opened)
        baseline_time = process_time() - start
        start = process_time()
        finger.accept(s.trust, s.host, s.notes, receipt, signed, opened, incidence)
        finger_time = process_time() - start
        old_raw = n
        stores["native"].append(common)
        stores["finger"].append([*common, incidence])
        original_pins = [native.pin(i) for i in range(epoch + 1)]
        alternate = [finger.pin(i) for i in range(epoch + 1)]
        require(alternate[:len(old)] == old, "previously enrolled auxiliary roots changed")
        old = alternate
        for a, b in zip(original_pins, alternate, strict=True):
            require((a.epoch, a.view, a.grouped, a.cover_epoch, a.cover_view)
                    == (b.epoch, b.view, b.grouped, b.cover_epoch, b.cover_view), "different original dates or source")
        archives = {name: pack_archive(issuer.publisher) for name, issuer in (("native", native), ("finger", finger))}
        modes = {"native": (native, s, original_pins, Reader(archives["native"])),
                 "finger": (finger, finger.serving_data(s), alternate, Reader(archives["finger"]))}
        roles = {}
        for kind in ("ordinary", "grouped"):
            qs = original_queries(s, native, kind)
            required = wanted(s, qs)
            values, packets = paired(modes, qs, required, kind, registered=True)
            for name in modes:
                ids = [p.commitment() for p in modes[name][2]]
                start = process_time()
                restored = reread(s.trust, s.host, s.notes, qs, kind, stores[name], packets[name], name == "finger", ids)
                require(restored == required, "unregistered cold reader output")
                values[name]["cold_reenrollment_and_read_cpu"] = process_time() - start
                values[name]["complete_cold_bytes"] = len(best_transport([stores[name], packets[name]])[0])
            roles[kind] = dict(questions=len(qs), records=sum(map(len, required)), methods=values,
                               answer=sha256(wire.encode(required)).hexdigest())
            q, pkt = qs[-1], packets["finger"][-1]
            pin = alternate[q[0]]
            for badpin in (replace(pin, schedule=original_pins[q[0]].schedule), replace(pin, root=original_pins[q[0]].root)):
                if badpin != pin:
                    try:
                        read_registered(pin.commitment(), badpin, q, pkt, kind)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("cross-profile native source was accepted")
        summary = dict(raw=n, native_issuer_cpu=baseline_time, finger_issuer_cpu=finger_time,
                       cumulative_native_mmb_joins=sum(v.joins for v in native.frontiers.values()),
                       cumulative_finger_joins=sum(v.joins for v in finger.logs.values()),
                       verified_group_rebuild_joins=finger.canonical_joins, finger_wrapped_heads=finger.wrapped_heads,
                       occurrences=finger.occurrences, unchanged_receipt_bytes=receipt.stat().st_size,
                       registered_incidence_bytes=len(wire.encode(incidence)), original_signed_size=s.sources["ordinary"][2],
                       registration_bytes={k:len(best_transport(v)[0]) for k, v in stores.items()},
                       outer_archive_bytes={k:len(v) for k,v in archives.items()},
                       group_open_cpu=finger.normalized_cpu, source_verification_cpu=finger.group_authority_cpu,
                       posting_cpu=finger.finger_cpu, outer_cpu=finger.outer_cpu, roles=roles)
        stages.append(summary)
        print(case, n, roles["ordinary"]["methods"], flush=True)
    return stages


def large(case, count, width):
    from check_four_slot_workloads import load
    from check_named_prefix_patricia import inputs, calendar, trace
    rows, labels, leaves, sample, trust, mapper_cpu = inputs(case, count)
    cadence = 0 if case == "go" else 32
    dates = calendar(case, count, cadence)
    start = process_time()
    manifests, edits, views, parts, _ = trace(labels, leaves, sample, trust, dates)
    original_build_cpu = process_time() - start
    _, _, _, anchor = load(case, cadence)
    origin = sha256(b"".join(v.raw + v.mapping for v in views)).hexdigest()
    require(anchor["original_native"] == origin, "wrong original native clock")
    versions = {route(k): ([views[e].size for e, _ in vs], [node for _, node in vs]) for k, vs in parts.items()}
    original = SimpleNamespace(raw=rows, tree=sample.tree, views={"ordinary":views}, ordinary=SimpleNamespace(versions=versions))
    native = Boundary(width)
    start = process_time()
    for frame in edits:
        native.append({k.to_bytes(32, "big"): head.posting for _, k, head in frame})
    native.flush()
    boundary_seconds = process_time() - start
    finger = FingerReleases(width)
    start = process_time()
    finger.install_frames(manifests, detailed(rows, labels, 0, count))
    finger.views = views
    finger_seconds = process_time() - start
    stable = finger.serving_data(original)
    positions = defaultdict(list)
    for p, row in enumerate(labels):
        for k in set(row):
            positions[k].append(p)
    hot = max(positions, key=lambda k:len(positions[k])); never = b"not-present-in-historical-source-control"
    require(never not in positions, "expected a genuine miss")
    names = sorted(positions)
    rng = Random(8121)
    cohorts = {"original": ([], []), "old-first": ([], [])}
    for i, v in enumerate(views):
        here = rng.choice(edits[i - 1])[0] if i and edits[i - 1] else hot
        spec = [(hot, False, max(0, v.size - 16), v.size), (here, True, max(0, v.size - 16), v.size),
                (rng.choice(names), True, max(0, v.size - 17), max(0, v.size - 1)),
                (never, False, max(0, v.size - 16), v.size)]
        for cohort, configs in (("original", spec),
                                ("old-first", [(hot, False, 0, min(16, v.size)),(hot, True, 0, min(16, v.size))])):
            qs, expected = cohorts[cohort]
            for name, last, low, high in configs:
                held_size = max(0, v.size - 1) if cohort == "original" and high < v.size else v.size
                qs.append([i, held_size, sample.tree.at(held_size).root, name, low, high, last, v.mapping])
                ps = positions.get(name, [])
                hits = ps[bisect_left(ps, low):bisect_left(ps, high)]
                expected.append(tuple((p, rows[p]) for p in (hits[-1:] if last else hits)))
    modes = {}
    archives = {}
    for tag, directory, archive in (("native", native, original), ("finger", finger.publisher, stable)):
        held = []
        for e, view in enumerate(views):
            u = directory.covered_at(e)
            held.append(Pin(e, view, None, u, views[u], directory.roots[u]))
        blob = pack_archive(directory)
        archives[tag] = len(blob)
        modes[tag] = (directory, archive, held, Reader(blob))
    report = {}
    for group, (qs, truth) in cohorts.items():
        compare, _ = paired(modes, qs, truth, "ordinary", registered=False)
        report[group] = dict(questions=len(qs), returned=sum(map(len, truth)), methods=compare,
                             answer=sha256(wire.encode(truth)).hexdigest())
    return dict(case=case, raw=count, signed_size=sample.signed_size, native_clock=origin,
                source="actual signed raw prefix and approved original WASM replay", releases=len(dates), delay=width,
                occurrences=finger.occurrences, canonical_rebuild_joins=finger.canonical_joins,
                finger_joins=sum(v.joins for v in finger.logs.values()), wrapped_heads=finger.wrapped_heads,
                finger_outer_joins=finger.publisher.joins, original_outer_joins=native.joins,
                original_group_and_native_trie_cpu=original_build_cpu, mapper_seconds=mapper_cpu,
                native_boundary_cpu=boundary_seconds, verified_finger_setup_cpu=finger_seconds,
                finger_posting_cpu=finger.finger_cpu, finger_group_authentication_cpu=finger.normalized_cpu,
                outer_archive_bytes=archives, cohorts=report)


if __name__ == "__main__":
    op = argparse.ArgumentParser(description=__doc__)
    op.add_argument("case", choices=("go", "sabre", "argon"))
    op.add_argument("--large", action="store_true")
    op.add_argument("--width", type=int, default=64)
    args = op.parse_args()
    allowed = sorted(os.sched_getaffinity(0))
    cpu = allowed[({"go":0, "sabre":1, "argon":2}[args.case] + 3 * args.large) % len(allowed)]
    os.sched_setaffinity(0, {cpu})
    if args.large:
        output = large(args.case, {"go":49152, "sabre":8192, "argon":24576}[args.case], args.width)
    else:
        if args.case == "argon":
            op.error("no approved Argon CARRY fixture")
        output = small(args.case)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (args.case + ("-replay" if args.large else "-stock") + ".json")).write_text(
        json.dumps(dict(cpu=cpu, result=output), indent=2) + "\n")
    print(args.case, "complete", flush=True)
