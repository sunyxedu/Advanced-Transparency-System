"""Compare a two-finger posting cover and the unchanged original grouped MMB on identical historical raw questions."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import replace
from copy import deepcopy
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
from finger_cover_source import FingerGroups, FingerReleases, KraftReleases
from later_cover_directory import Boundary
from margin_source import AREA as MARGIN
from multihead_repair_receiver import best_transport
from original_extension_indexes import build_case
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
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


def same_old(modes, labels, *, registrations=None):
    """Keep the original raw hash, auxiliary root and name/window identical while advancing only an authorized cover."""
    _, first, old_pins, _ = next(iter(modes.values()))
    positions = defaultdict(list)
    for i, row in enumerate(labels):
        for name in set(row):
            positions[name].append(i)
    hot, hits = max(positions.items(), key=lambda item:len(item[1]))
    dates = sorted({pin.cover_epoch for pin in old_pins})
    early = sorted({next(e for e, pin in enumerate(old_pins)
                         if bisect_left(hits, pin.view.size) >= need)
                    for need in (1, min(16, len(hits)))})
    results = []
    for e in early:
        old = old_pins[e].view
        before = bisect_left(hits, old.size)
        ranges = [("first", hits[0], hits[0] + 1, False), ("old-tip", 0, old.size, True),
                  ("last-three", hits[max(0, before - 3)], old.size, False)]
        for role in (("ordinary", "grouped") if registrations is not None else ("ordinary",)):
            aux = old.mapping if role == "ordinary" else old_pins[e].grouped.root
            for label, lo, hi, last in ranges:
                ask = [e, old.size, old.raw, hot, lo, hi, last, aux]
                result = hits[bisect_left(hits, lo):bisect_left(hits, hi)]
                answer = tuple((p, first.raw[p]) for p in (result[-1:] if last else result))
                costs = []
                for u in dates:
                    if u < e:
                        continue
                    methods = {}
                    for name, (_, source, pins, archive) in modes.items():
                        if registrations is None:
                            oldpin, late = pins[e], pins[u]
                        else:
                            independent = registrations[name]
                            oldpin, late = independent.pin(e), independent.pin(u)
                            require((oldpin.commitment(), late.commitment()) == (pins[e].commitment(), pins[u].commitment()),
                                    "different independently enrolled old/later issuer")
                        require(late.cover_epoch == u, "expected an actually issued covering endpoint")
                        schedule = None
                        if registrations is not None:
                            schedule = sha256(wire.encode([b"FPoldcut", oldpin.commitment(), late.commitment()])).digest()
                        chosen = Pin(e, oldpin.view, oldpin.grouped, u, late.cover_view, late.root, schedule)
                        proof = respond(archive, source, ask, role, covering_epoch=u)
                        got = (read_registered(chosen.commitment(), chosen, ask, proof, role) if registrations is not None
                               else read(chosen, ask, proof, role))
                        require(got == answer, "a fixed old original query changed with its covering root")
                        methods[name] = dict(forks=len(wire.decode(proof)[2]) // 112, packet_bytes=len(proof))
                    n = old_pins[u].cover_view.size
                    count = bisect_left(hits, n)
                    costs.append(dict(cover=u, raw=n, after_old=count - before,
                                      after_hi=count - bisect_left(hits, hi), methods=methods))
                results.append(dict(role=role, case=label, old=e, old_raw=old.size, raw_hash=old.raw.hex(),
                                    mapping=aux.hex(), key=hot.hex(), lo=lo, hi=hi, latest=last,
                                    p=before, p_at_hi=bisect_left(hits, hi), k=len(answer),
                                    answers_sha256=sha256(wire.encode(answer)).hexdigest(), costs=costs))
    return results


def reenroll(trust, host, notes, recorded, name, occurrence_type):
    """First reader needs only the original profile, real receipts/openings, public questions and received bytes."""
    issuer = {"native": lambda: Releases(2, covering=True), "finger": lambda: occurrence_type(2),
              "keep-groups": lambda: FingerGroups(2)}[name]()
    with TemporaryDirectory() as scratch:
        path = Path(scratch) / "original.receipt"
        for stage in wire.decode(wire.encode(recorded)):
            certificate, signed, opened, *facts = stage
            path.write_bytes(certificate)
            issuer.accept(trust, host, notes, path, signed, opened, *facts)
    return issuer


def reread(trust, host, notes, qs, role, recorded, packets, name, expected_pins, *, occurrence_type=FingerReleases):
    issuer = reenroll(trust, host, notes, recorded, name, occurrence_type)
    output = []
    for q, pkt in zip(qs, packets, strict=True):
        pin = issuer.pin(q[0])
        output.append(read_registered(expected_pins[q[0]], pin, q, pkt, role))
    return output


def disclosed_packet(s, pins, qs, gold):
    coords = sorted({(q[0], q[1]) for q in qs})
    bridges = [b"".join(consistency_path(s.tree.at(pins[e].view.size), n)) for e, n in coords]
    used = sorted({p for item in gold for p, _ in item})
    return [bridges, [s.raw[p] for p in used]]


def read_disclosed(trust, host, notes, qs, role, recorded, payload, expected_pins, *, occurrence_type=FingerReleases):
    """Receiving all authenticated groups already permits direct answers and sharing returned raw bodies."""
    issuer = occurrence_type(2)
    postings = defaultdict(list)
    with TemporaryDirectory() as scratch:
        path = Path(scratch) / "genuine.receipt"
        for certificate, signed, opened, details in wire.decode(wire.encode(recorded)):
            path.write_bytes(certificate)
            issuer.accept(trust, host, notes, path, signed, opened, details)
            for p, h, keys in details:
                for key in keys:
                    postings[key].append((p, h))
    bridges, bodies = payload
    held_raw = {}
    slices = []
    requested = {}
    for e, n, raw, name, lo, hi, last, aux in qs:
        pin = issuer.pin(e)
        require(pin.commitment() == expected_pins[e] and aux == (pin.view.mapping if role == "ordinary" else pin.grouped.root)
                and 0 <= lo <= hi <= n <= pin.view.size and type(last) is bool, "wrong original query or schedule")
        require(held_raw.setdefault((e, n), raw) == raw, "contradictory old raw head")
        row = postings.get(route(name).to_bytes(32, "big"), ())
        left = bisect_left(row, lo, key=lambda v:v[0])
        right = bisect_left(row, hi, key=lambda v:v[0])
        found = row[max(left, right - 1) if last else left:right]
        requested.update(found)
        slices.append(found)
    require(len(held_raw) == len(bridges) and len(requested) == len(bodies), "incomplete actual source answer")
    for ((e, n), h), path in zip(sorted(held_raw.items()), bridges, strict=True):
        view = issuer.pin(e).view
        require(len(path) % 32 == 0, "bad old raw inclusion bridge")
        verify_consistency(n, view.size, h, view.raw, tuple(path[j:j + 32] for j in range(0, len(path), 32)))
    raw = dict(zip(sorted(requested), bodies, strict=True))
    require(all(TreeHash.leaf(v) == requested[p] for p, v in raw.items()), "substituted raw original")
    return [tuple((p, raw[p]) for p, _ in row) for row in slices]


def small(case, occurrence_type=FingerReleases, *, only_ladder=False):
    cuts = [20, 144, 189] if case == "go" else [16, 128, 464]
    native, finger, intact = Releases(2, covering=True), occurrence_type(2), FingerGroups(2)
    stores = {"native": [], "finger": [], "keep-groups": []}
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
        start = process_time()
        intact.accept(s.trust, s.host, s.notes, receipt, signed, opened, s.grouped.group_nodes)
        intact_time = process_time() - start
        old_raw = n
        stores["native"].append(common)
        stores["finger"].append([*common, incidence])
        stores["keep-groups"].append(common)
        original_pins = [native.pin(i) for i in range(epoch + 1)]
        alternate = [finger.pin(i) for i in range(epoch + 1)]
        require(alternate[:len(old)] == old, "previously enrolled auxiliary roots changed")
        old = alternate
        for a, b in zip(original_pins, alternate, strict=True):
            require((a.epoch, a.view, a.grouped, a.cover_epoch, a.cover_view)
                    == (b.epoch, b.view, b.grouped, b.cover_epoch, b.cover_view), "different original dates or source")
        group_pins = [intact.pin(i) for i in range(epoch + 1)]
        archives = {name: pack_archive(issuer.publisher)
                    for name, issuer in (("native", native), ("finger", finger), ("keep-groups", intact))}
        modes = {"native": (native, s, original_pins, Reader(archives["native"])),
                 "finger": (finger, finger.serving_data(s), alternate, Reader(archives["finger"])),
                 "keep-groups": (intact, intact.serving_data(s), group_pins, Reader(archives["keep-groups"]))}
        if only_ladder:
            if n == cuts[-1]:
                registrations = {name: reenroll(s.trust, s.host, s.notes, stores[name], name, occurrence_type) for name in modes}
                return same_old(modes, s.labels[:n], registrations=registrations)
            continue
        roles = {}
        for kind in ("ordinary", "grouped"):
            qs = original_queries(s, native, kind)
            required = wanted(s, qs)
            values, packets = paired(modes, qs, required, kind, registered=True)
            for name in modes:
                ids = [p.commitment() for p in modes[name][2]]
                start = process_time()
                restored = reread(s.trust, s.host, s.notes, qs, kind, stores[name], packets[name], name, ids,
                                  occurrence_type=occurrence_type)
                require(restored == required, "unregistered cold reader output")
                values[name]["cold_reenrollment_and_read_cpu"] = process_time() - start
                values[name]["complete_cold_bytes"] = len(best_transport([stores[name], packets[name]])[0])
            explicit = disclosed_packet(s, alternate, qs, required)
            start = process_time()
            require(read_disclosed(s.trust, s.host, s.notes, qs, kind, stores["finger"], explicit,
                                   [p.commitment() for p in alternate], occurrence_type=occurrence_type) == required,
                    "direct complete enrollment differs")
            elapsed = process_time() - start
            disclosure = dict(complete_cold_bytes=len(best_transport([stores["finger"], explicit])[0]),
                              cold_cpu=elapsed)
            roles[kind] = dict(questions=len(qs), records=sum(map(len, required)), methods=values,
                               answer=sha256(wire.encode(required)).hexdigest(), direct_full_registration=disclosure)
            if kind == "ordinary" and n == s.views["ordinary"][-1].size:
                import rank_batch_service as direct
                classic, _ = direct.build(s, qs)
                bundle = [b"RBcold01", s.receipts[kind].read_bytes(), s.signature, classic]
                start = process_time()
                answered, _ = direct.cold(s.trust, s.images[kind], s.host, s.notes, qs, wire.encode(bundle))
                elapsed = process_time() - start
                require(list(answered) == required, "ordinary original cold endpoint differs")
                roles[kind]["one_terminal_original_bi"] = dict(complete_cold_bytes=len(best_transport(bundle)[0]),
                                                              cold_cpu=elapsed)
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
        denied = []
        if n == cuts[-1] and incidence:
            altered = deepcopy(stores["finger"])
            altered[-1][-1][0][1] = bytes(32)
            try:
                reread(s.trust, s.host, s.notes, [], "ordinary", altered, [], "finger", [], occurrence_type=occurrence_type)
            except ValueError:
                denied.append("substituted original occurrence leaf")
            else:
                raise AssertionError("unopened source occurrence used in new posting shape")
        summary = dict(raw=n, native_issuer_cpu=baseline_time, finger_issuer_cpu=finger_time,
                       group_finger_issuer_cpu=intact_time, group_finger_joins=sum(v.joins for v in intact.logs.values()),
                       cumulative_native_mmb_joins=sum(v.joins for v in native.frontiers.values()),
                       cumulative_finger_joins=sum(v.joins for v in finger.logs.values()),
                       verified_group_rebuild_joins=finger.canonical_joins, finger_wrapped_heads=finger.wrapped_heads,
                       occurrences=finger.occurrences, unchanged_receipt_bytes=receipt.stat().st_size,
                       registered_incidence_bytes=len(wire.encode(incidence)), original_signed_size=s.sources["ordinary"][2],
                       registration_bytes={k:len(best_transport(v)[0]) for k, v in stores.items()},
                       outer_archive_bytes={k:len(v) for k,v in archives.items()},
                       group_open_cpu=finger.normalized_cpu, source_verification_cpu=finger.group_authority_cpu,
                       posting_cpu=finger.finger_cpu, outer_cpu=finger.outer_cpu, roles=roles, denied=denied)
        stages.append(summary)
        print(case, n, roles["ordinary"]["methods"], flush=True)
    return stages


def large(case, count, width, occurrence_type=FingerReleases, *, only_ladder=False):
    from check_four_slot_workloads import load
    from check_named_prefix_patricia import inputs, calendar, trace
    import checkpoint_manifest as manifest
    import nested_binary_control as typed
    import nested_terminal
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
    start = process_time()
    old_state = {}
    for m in manifests:
        for key, ref in m.rows:
            if key not in old_state:
                old_state[key] = nested_terminal.Frontier()
            actual_head = old_state[key].append_leaf(ref)
            typed.head(actual_head)
    old_posting_seconds = process_time() - start
    assert all(v.root == versions[k][1][-1].item for k, v in old_state.items())
    original = SimpleNamespace(raw=rows, tree=sample.tree, views={"ordinary":views}, ordinary=SimpleNamespace(versions=versions))
    native = Boundary(width)
    start = process_time()
    for frame in edits:
        native.append({k.to_bytes(32, "big"): head.posting for _, k, head in frame})
    native.flush()
    boundary_seconds = process_time() - start
    finger = occurrence_type(width)
    start = process_time()
    finger.install_frames(manifests, detailed(rows, labels, 0, count))
    finger.views = views
    finger_seconds = process_time() - start
    stable = finger.serving_data(original)
    handles = {}
    for m in manifests:
        a, b = m.base, m.base + m.count
        same, nodes = manifest.from_leaves(trust.policy, a, leaves[a:b], labels[a:b])
        require(same.statement() == m.statement(), "different source normalization binding")
        handles.update({(k, v.ref.first): v for k, v in nodes})
    intact = FingerGroups(width)
    start = process_time()
    intact.install_frames(manifests, handles)
    intact_seconds = process_time() - start
    intact.views = views
    positions = defaultdict(list)
    for p, row in enumerate(labels):
        for k in set(row):
            positions[k].append(p)
    hot = max(positions, key=lambda k:len(positions[k])); never = b"not-present-in-historical-source-control"
    require(never not in positions, "expected a genuine miss")
    names = sorted(positions)
    rng = Random(8121)
    cohorts = {"original": ([], []), "old-first": ([], []), "first-actual": ([], [])}
    for i, v in enumerate(views):
        here = rng.choice(edits[i - 1])[0] if i and edits[i - 1] else hot
        spec = [(hot, False, max(0, v.size - 16), v.size), (here, True, max(0, v.size - 16), v.size),
                (rng.choice(names), True, max(0, v.size - 17), max(0, v.size - 1)),
                (never, False, max(0, v.size - 16), v.size)]
        born = positions[hot][0]
        first_actual = [(hot, False, born, born + 1), (hot, True, born, born + 1)] if born < v.size else []
        for cohort, configs in (("original", spec), ("first-actual", first_actual),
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
    for tag, directory, archive in (("native", native, original), ("finger", finger.publisher, stable),
                                    ("keep-groups", intact.publisher, intact.serving_data(original))):
        held = []
        for e, view in enumerate(views):
            u = directory.covered_at(e)
            held.append(Pin(e, view, None, u, views[u], directory.roots[u]))
        blob = pack_archive(directory)
        archives[tag] = len(blob)
        modes[tag] = (directory, archive, held, Reader(blob))
    if only_ladder:
        return same_old(modes, labels)
    report = {}
    for group, (qs, truth) in cohorts.items():
        compare, _ = paired(modes, qs, truth, "ordinary", registered=False)
        report[group] = dict(questions=len(qs), returned=sum(map(len, truth)), methods=compare,
                             answer=sha256(wire.encode(truth)).hexdigest())
    return dict(case=case, raw=count, signed_size=sample.signed_size, native_clock=origin,
                source="actual signed raw prefix and approved original WASM replay", releases=len(dates), delay=width,
                occurrences=finger.occurrences, canonical_rebuild_joins=finger.canonical_joins,
                finger_joins=sum(v.joins for v in finger.logs.values()), wrapped_heads=finger.wrapped_heads,
                group_finger_joins=sum(v.joins for v in intact.logs.values()), group_finger_posting_cpu=intact.finger_cpu,
                group_finger_and_outer_cpu=intact_seconds,
                native_posting_cpu=old_posting_seconds, native_mmb_joins=sum(tree.joins for tree in old_state.values()),
                finger_outer_joins=finger.publisher.joins, original_outer_joins=native.joins,
                original_group_and_native_trie_cpu=original_build_cpu, mapper_seconds=mapper_cpu,
                native_boundary_cpu=boundary_seconds, verified_finger_setup_cpu=finger_seconds,
                finger_posting_cpu=finger.finger_cpu, finger_group_authentication_cpu=finger.normalized_cpu,
                outer_archive_bytes=archives, cohorts=report)


if __name__ == "__main__":
    op = argparse.ArgumentParser(description=__doc__)
    op.add_argument("case", choices=("go", "sabre", "argon"))
    op.add_argument("--large", action="store_true")
    op.add_argument("--kraft", action="store_true")
    op.add_argument("--only-ladder", action="store_true")
    op.add_argument("--width", type=int, default=64)
    args = op.parse_args()
    allowed = sorted(os.sched_getaffinity(0))
    cpu = allowed[({"go":0, "sabre":1, "argon":2}[args.case] + 3 * args.large) % len(allowed)]
    os.sched_setaffinity(0, {cpu})
    occurrence_type = KraftReleases if args.kraft else FingerReleases
    if args.large:
        output = large(args.case, {"go":49152, "sabre":8192, "argon":24576}[args.case], args.width, occurrence_type,
                       only_ladder=args.only_ladder)
    else:
        if args.case == "argon":
            op.error("no approved Argon CARRY fixture")
        output = small(args.case, occurrence_type, only_ladder=args.only_ladder)
    OUT.mkdir(parents=True, exist_ok=True)
    name = ("kraft-" if args.kraft else "") + args.case + ("-replay" if args.large else "-stock")
    if args.only_ladder:
        name += "-same-old"
    (OUT / (name + ".json")).write_text(json.dumps(dict(cpu=cpu, occurrence_layout=occurrence_type.domain.decode(),
                                                       result=output), indent=2) + "\n")
    print(args.case, "complete", flush=True)
