"""Register dated shards from original CARRY issuances, then check old native pins and reversible gap windows."""

import argparse
from bisect import bisect_left
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_cochange_source import data
from check_extended_source_queries import questions
from check_shared_window_service import wanted
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from monotone_graph import Reader
import nested_postings as posting
import nested_terminal as terminal
from multihead_repair_receiver import best_transport
from packed_digit_runs import require
import rank_batch_service as original
import rank_envelope_batch as rfc
from rank_page_cover import Directory
import shared_issuance_cover as issued
import shared_manifest_source as carry
from shared_order_source import records
from temporal_subroot_catalogue import snapshots
from temporal_subroot_history import Catalogue, hashed, history_packet, history_read, omega, value
import temporal_subroot_batch as joint


OUT = Path("tmp/temporal-subroot-catalogue-2026-11-23")


def enrollment(source, manifests, evidence):
    allrows = []
    for raw, names in zip(source.raw, source.labels, strict=True):
        keys = sorted({route(v) for v in names})
        allrows.append([TreeHash.leaf(raw), [omega(k) for k in keys]])
    return [b"TSHsrc01", evidence.read_bytes(), source.signature, carry.encode(manifests), allrows]


def original_rows(trust, host, notes, setup):
    tag, certificate, signature, openings, allrows = setup
    require(tag == b"TSHsrc01", "wrong cumulative source registration")
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "original.receipt"
        path.write_bytes(certificate)
        verified = carry.verify(trust, path, host, signature, openings, notes)
    source, manifests = verified.binary, verified.manifests
    require(type(allrows) is list and len(allrows) == source[1].state.size, "incomplete original raw horizon")
    chronological = Directory(TreeHash, False)
    labelled = []
    for i, (h, names) in enumerate(allrows):
        require(type(h) is bytes and len(h) == 32 and type(names) is list, "wrong normalized original row")
        keys = [value(name) for name in names]
        require(all(k is not None for k in keys) and keys == sorted(set(keys)), "incorrect original routed set")
        chronological.append_leaf(h)
        if keys:
            labelled.append([i, h, keys])
    require(chronological.root() == source[1].state.raw, "different signed original raw root")
    facts = records(manifests, labelled)
    return source, manifests, allrows, len(facts)


def source_projection(trust, host, notes, setup, capacity, shards, replay, delay):
    source, manifests, allrows, count = original_rows(trust, host, notes, setup)
    ctx = hashed(b"TSHreg01", [trust.policy, trust.rules().scope, sha256(setup[1]).digest(),
                               source[1].wire(), replay, delay])
    out = Catalogue(capacity, shards, ctx)
    rel = [0] + [m.base + m.count for m in manifests]
    grant_dates = set(snapshots(len(manifests), replay, delay))
    out.publish(0)
    deltas = terminal.Archive()
    progress = [None]
    for i, m in enumerate(manifests, 1):
        for p in range(m.base, rel[i]):
            h, names = allrows[p]
            deltas.add(posting.Node.single(p, hashed(b"TSHdelta", allrows[p])))
            out.ingest(p, h, [int.from_bytes(k, "big") for k in names])
        if i in grant_dates:
            out.publish(i)
        progress.append(deltas.top)
    return source, out, rel, progress, allrows, count


def date_for(dates, t, replay, delay):
    return min((s for s in dates if t - replay <= s <= t + delay), key=lambda s: (abs(t - s), -s))


def descriptor(q, chosen, sizes):
    i, n, _, name, lo, hi, last, _ = q
    s = chosen[i]
    at = min(n, sizes[s])
    return s, route(name), at, min(lo, at), min(hi, at), last


def context(s, qs):
    ids = sorted({q[0] for q in qs})
    views = s.catalogues["ordinary"].prove(ids)
    refs = issued.verify(s.sources["ordinary"], ids, views)
    final = s.sources["ordinary"][1].state
    pins, _ = original.requests_at(qs, refs, final)
    paths = bytearray()
    rfc._raw_packet(s.tree.at(final.size), rfc._params(final.size, pins), (), pins, paths)
    return views, bytes(paths)


def tails(qs, chosen, sizes):
    ends = {}
    for q in qs:
        i, _, _, _, _, hi, _, _ = q
        start = sizes[chosen[i]]
        if start < hi:
            ends[i] = max(ends.get(i, start), hi)
    return [(i, sizes[chosen[i]], end) for i, end in sorted(ends.items())]


def publication_controls(context, width, sizes, rows, windows):
    controls = []
    for replay, delay, shards in windows:
        directory = Catalogue(width, shards, context)
        grants = set(snapshots(len(sizes) - 1, replay, delay))
        directory.publish(0)
        for i, (start, end) in enumerate(zip(sizes, sizes[1:]), 1):
            for pos in range(start, end):
                h, names = rows[pos]
                directory.ingest(pos, h, [value(v) for v in names])
            if i in grants:
                directory.publish(i)
        controls.append(dict(replay=replay, delay=delay, shards=shards, shard_joins=directory.joins,
                             slot_hashes=directory.slot_hashes, licences=len(directory.bodies),
                             licence_ledger_nodes=len(directory.ledger.nodes) - 1))
    return controls


def publish_response(s, c, sizes, progress, rows, replay, delay, qs):
    chosen = {q[0]: date_for(c.snapshots, q[0], replay, delay) for q in qs}
    query_keys = sorted({descriptor(q, chosen, sizes) for q in qs})
    baselines = joint.build(c, sizes, query_keys)
    disclosed = [[rows[a:b], history_packet(progress[i], a, b, False)] for i, a, b in tails(qs, chosen, sizes)]
    positions = sorted({p for hits in wanted(s, qs) for p, _ in hits})
    return [*context(s, qs), baselines, disclosed, [[p, s.raw[p]] for p in positions]]


def bind_views(source, qs, frames, rawpath):
    require(qs, "empty query workload")
    ids = sorted({q[0] for q in qs})
    # These are the genuine BI/CARRY-issued old auxiliary mappings, including the client's held old raw pins.
    views = issued.verify(source, ids, frames)
    end = source[1].state
    rawpins, _ = original.requests_at(qs, views, end)
    reader = Reader(rawpath)
    rfc._read_raw(end.size, rfc._params(end.size, rawpins), (), rawpins, {}, reader)
    reader.done()
    return ids, rawpins


def receive(source, pins, sizes, progress, replay, delay, qs, answer):
    frames, rawpath, baselines, disclosed, bodies = answer
    ids, rawpins = bind_views(source, qs, frames, rawpath)
    chosen = {i: date_for(pins, i, replay, delay) for i in ids}
    descriptors = sorted({descriptor(q, chosen, sizes) for q in qs})
    base, stats = joint.read(pins, sizes, descriptors, baselines)
    suffix = {}
    extents = tails(qs, chosen, sizes)
    require(len(extents) == len(disclosed), "incomplete normalized source tail")
    for (i, a, b), (rows, path) in zip(extents, disclosed, strict=True):
        taken = history_read(progress[i], a, b, False, path)
        require(len(rows) == b - a and tuple((p, hashed(b"TSHdelta", v)) for p, v in enumerate(rows, a)) == taken,
                "wrong complete original normalized frames")
        per_key = {}
        for p, (h, names) in enumerate(rows, a):
            for name in names:
                per_key.setdefault(name, []).append((p, h))
        suffix[i] = per_key
    raw = dict(bodies)
    require(len(raw) == len(bodies), "duplicate returned position")
    answers, used = [], set()
    for q in qs:
        i, n, _, _, lo, hi, last, _ = q
        desc = descriptor(q, chosen, sizes)
        hits = list(base[desc])
        hits.extend((p, h) for p, h in suffix.get(i, {}).get(omega(desc[1]), ()) if lo <= p < hi)
        if last:
            hits = hits[-1:]
        receipt = []
        for p, h in hits:
            require(p in raw and TreeHash.leaf(raw[p]) == h, "different returned original body")
            receipt.append((p, raw[p]))
            used.add(p)
        answers.append(tuple(receipt))
    require(set(raw) == used, "surplus original payload")
    return answers, dict(distinct_baselines=len(base), **stats,
                         tail_normalized_rows=sum(b - a for _, a, b in extents), genuine_aux_views=len(ids),
                         old_raw_pins=len(rawpins), returned_bodies=len(used), chosen=chosen)


def disclosure_control(trust, host, notes, qs, packet):
    setup, frames, rawpath, bodies = packet
    source, _, allrows, _ = original_rows(trust, host, notes, setup)
    bind_views(source, qs, frames, rawpath)
    positions = {}
    for p, (_, names) in enumerate(allrows):
        for name in names:
            positions.setdefault(name, []).append(p)
    raw = dict(bodies)
    require(len(raw) == len(bodies) and all(type(p) is int and 0 <= p < len(allrows)
                and TreeHash.leaf(data) == allrows[p][0] for p, data in bodies), "wrong disclosed originals")
    used, answers = set(), []
    for _, _, _, name, lo, hi, latest, _ in qs:
        items = positions.get(omega(route(name)), ())
        a, b = bisect_left(items, lo), bisect_left(items, hi)
        if latest:
            a = max(a, b - 1)
        hits = []
        for p in items[a:b]:
            require(p in raw, "missing disclosed original")
            used.add(p)
            hits.append((p, raw[p]))
        answers.append(tuple(hits))
    require(used == set(raw), "surplus disclosed original")
    return answers


def exercise(case, replay, delay, shards, exhaustive):
    n = 144 if case == "go" else 464
    s, manifests, evidence = data(case, n)
    # Public capacity chosen for this run. New key names, ordering and counts are learned only as rows arrive.
    capacity = 128 if case == "go" else 512
    setup = enrollment(s, manifests, evidence)
    source, catalogue, sizes, progress, rows, nfacts = source_projection(
        s.trust, s.host, s.notes, caps.decode(caps.encode(setup)), capacity, shards, replay, delay)
    assert source[0].scope == s.sources["ordinary"][0].scope and source[1:] == s.sources["ordinary"][1:]
    held = {d: catalogue.seal(d) for d in catalogue.snapshots}
    rawpins = [p.item.encode() if p else None for p in progress]
    full = s.requests["ordinary"]
    sample = full if exhaustive else [*full[::61], *questions(s, "ordinary", False), *questions(s, "ordinary", True)]
    packet = publish_response(s, catalogue, sizes, progress, rows, replay, delay, sample)
    def check(p):
        return receive(source, held, sizes, rawpins, replay, delay, sample, p)
    # Round-trip bytes and check every result against direct original answer semantics.
    wire = caps.encode(packet)
    ans, stats = check(caps.decode(wire))
    assert ans == wanted(s, sample)
    standard = original.build(s, sample)[0]
    assert list(original.read(source, sample, standard)[0]) == ans
    raw_original = [b"RBcold01", s.receipts["ordinary"].read_bytes(), s.signature, standard]
    assert list(original.cold(s.trust, s.images["ordinary"], s.host, s.notes, sample, caps.encode(raw_original))[0]) == ans
    direct_disclosure = [setup, packet[0], packet[1], packet[4]]
    assert disclosure_control(s.trust, s.host, s.notes, sample, caps.decode(caps.encode(direct_disclosure))) == ans
    rejected = []
    def reject(name, update):
        bad = deepcopy(packet)
        update(bad)
        try:
            check(bad)
        except (ValueError, IndexError, TypeError, KeyError, AssertionError):
            rejected.append(name)
        else:
            raise AssertionError(name)
    reject("different registered shard", lambda p: p[2][1][0][2][0].__setitem__(1, bytes(32)))
    if packet[3]:
        reject("missing normalized suffix row", lambda p: p[3][0][0].pop())
    if packet[4]:
        reject("changed returned original", lambda p: p[4][0].__setitem__(1, b"x"))
    gap = next((j for j, item in enumerate(packet[2][2]) if
                any(type(v) is bytes and v in catalogue.body_by_gap for v in item[0])), None)
    if gap is not None:
        reject("forged historical adjacency", lambda p: p[2][2][gap].__setitem__(1, bytes(32)))
    reject("trailing statement", lambda p: p[2][2].append(None))
    result = dict(case=case, raw_rows=n, distinct_occurrences=nfacts, named_keys=len(catalogue.slot) - 1,
                  replay=replay, delay=delay, shards=shards, original_releases=sizes, actual_shard_dates=sorted(held),
                  shard_hashes=catalogue.joins, slot_row_hashes=catalogue.slot_hashes,
                  ledger_licences=len(catalogue.bodies), immutable_licence_bytes=sum(map(len, catalogue.bodies)),
                  cumulative_posting_nodes=sum(len(a.nodes) - 1 for a in catalogue.post.values()),
                  cumulative_gap_nodes=sum(len(a.nodes) - 1 for a in catalogue.gaps.values()),
                  licence_ledger_nodes=len(catalogue.ledger.nodes) - 1,
                  original_carry_bytes=evidence.stat().st_size, original_carry_sha256=sha256(evidence.read_bytes()).hexdigest(),
                  original_native_receipt_bytes=s.receipts["ordinary"].stat().st_size, signed_tree_size=source[2],
                  received_questions=len(sample), prototype_response_bytes=len(wire), original_response_bytes=len(standard),
                  same_transport_batch_bytes=len(best_transport(packet)[0]),
                  same_transport_original_bytes=len(best_transport(caps.decode(standard))[0]),
                  complete_reenrollment_bytes=len(best_transport([setup, packet])[0]),
                  complete_original_bytes=len(best_transport(raw_original)[0]),
                  direct_full_disclosure_bytes=len(best_transport(direct_disclosure)[0]),
                  registration_bytes_alone=len(best_transport(setup)[0]),
                  matched_answers_sha256=sha256(caps.encode(ans)).hexdigest(), denied=rejected, **stats)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (case + ("-all" if exhaustive else "-sample") + ".json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case", choices=("go", "sabre"))
    ap.add_argument("--replay", type=int, default=1)
    ap.add_argument("--delay", type=int, default=1)
    ap.add_argument("--shards", type=int, default=4)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--profiles-only", action="store_true")
    args = ap.parse_args()
    if args.profiles_only:
        n = 144 if args.case == "go" else 464
        width = 128 if args.case == "go" else 512
        src, m, evidence = data(args.case, n)
        dataset = enrollment(src, m, evidence)
        _, registered, sizes, _, rows, _ = source_projection(
            src.trust, src.host, src.notes, dataset, width, args.shards, args.replay, args.delay)
        modes = [(r, l, j) for r, l in ((0, 0), (args.replay, args.delay)) for j in (1, 4, 16, width)]
        result = publication_controls(registered.context, width, sizes, rows, modes)
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / (args.case + "-publication.json")).write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result))
    else:
        exercise(args.case, args.replay, args.delay, args.shards, args.all)
