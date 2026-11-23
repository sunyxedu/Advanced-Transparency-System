"""Register dated shards from original CARRY issuances, then check old native pins and reversible gap windows."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from check_cochange_source import data
from check_extended_source_queries import questions
from check_shared_window_service import wanted
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from monotone_graph import Reader
import nested_postings as posting
import nested_terminal as terminal
from packed_digit_runs import require
import rank_batch_service as original
import rank_envelope_batch as rfc
import shared_issuance_cover as issued
from shared_order_source import records
from temporal_subroot_catalogue import snapshots
from temporal_subroot_history import Catalogue, hashed, history_packet, history_read, omega, read


OUT = Path("tmp/temporal-subroot-catalogue-2026-11-23")


def source_projection(source, manifests, evidence, capacity, shards, replay, delay):
    labelled = []
    allrows = []
    for i, (raw, names) in enumerate(zip(source.raw, source.labels, strict=True)):
        h = TreeHash.leaf(raw)
        keys = sorted({route(v) for v in names})
        allrows.append([h, [omega(k) for k in keys]])
        if keys:
            labelled.append([i, h, keys])
    # Each original committed group is independently reconstructed, including positions and original raw hashes.
    facts = records(manifests, labelled)
    ctx = hashed(b"TSHreg01", [source.trust.policy, source.trust.rules().scope, sha256(evidence.read_bytes()).digest(),
                               source.sources["ordinary"][1].wire(), replay, delay])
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
    return out, rel, progress, allrows, len(facts)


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
        i, n, _, _, lo, hi, _, _ = q
        start = sizes[chosen[i]]
        if start < hi:
            ends[i] = max(ends.get(i, start), hi)
    return [(i, sizes[chosen[i]], end) for i, end in sorted(ends.items())]


def publish_response(s, c, sizes, progress, rows, replay, delay, qs):
    chosen = {q[0]: date_for(c.snapshots, q[0], replay, delay) for q in qs}
    query_keys = sorted({descriptor(q, chosen, sizes) for q in qs})
    baselines = [c.prove(*desc) for desc in query_keys]
    disclosed = [[rows[a:b], history_packet(progress[i], a, b, False)] for i, a, b in tails(qs, chosen, sizes)]
    positions = sorted({p for hits in wanted(s, qs) for p, _ in hits})
    return [*context(s, qs), baselines, disclosed, [[p, s.raw[p]] for p in positions]]


def receive(source, pins, sizes, progress, replay, delay, qs, answer):
    frames, rawpath, baselines, disclosed, bodies = answer
    require(qs, "empty query workload")
    ids = sorted({q[0] for q in qs})
    # These are the genuine BI/CARRY-issued old auxiliary mappings, including the client's held old raw pins.
    views = issued.verify(source, ids, frames)
    end = source[1].state
    rawpins, _ = original.requests_at(qs, views, end)
    reader = Reader(rawpath)
    rfc._read_raw(end.size, rfc._params(end.size, rawpins), (), rawpins, {}, reader)
    reader.done()
    chosen = {i: date_for(pins, i, replay, delay) for i in ids}
    descriptors = sorted({descriptor(q, chosen, sizes) for q in qs})
    require(len(descriptors) == len(baselines), "missing historical directory opening")
    base = {}
    gaps = 0
    for desc, evidence in zip(descriptors, baselines, strict=True):
        s, key, at, lo, hi, last = desc
        base[desc] = read(pins[s], s, sizes[s], key, at, lo, hi, last, evidence)
        gaps += evidence[0][3][1] != omega(key)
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
    return answers, dict(distinct_baselines=len(base), historical_gap_openings=gaps,
                         tail_normalized_rows=sum(b - a for _, a, b in extents), genuine_aux_views=len(ids),
                         old_raw_pins=len(rawpins), returned_bodies=len(used), chosen=chosen)


def exercise(case, replay, delay, shards, exhaustive):
    n = 144 if case == "go" else 464
    s, manifests, evidence = data(case, n)
    # Public capacity chosen for this run. New key names, ordering and counts are learned only as rows arrive.
    capacity = 128 if case == "go" else 512
    catalogue, sizes, progress, rows, nfacts = source_projection(s, manifests, evidence, capacity, shards, replay, delay)
    held = {d: catalogue.seal(d) for d in catalogue.snapshots}
    rawpins = [p.item.encode() if p else None for p in progress]
    full = s.requests["ordinary"]
    sample = full if exhaustive else [*full[::61], *questions(s, "ordinary", False), *questions(s, "ordinary", True)]
    packet = publish_response(s, catalogue, sizes, progress, rows, replay, delay, sample)
    source = s.sources["ordinary"]
    def check(p):
        return receive(source, held, sizes, rawpins, replay, delay, sample, p)
    # Round-trip bytes and check every result against direct original answer semantics.
    wire = caps.encode(packet)
    ans, stats = check(caps.decode(wire))
    assert ans == wanted(s, sample)
    standard = original.build(s, sample)[0]
    assert list(original.read(source, sample, standard)[0]) == ans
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
    reject("different registered shard", lambda p: p[2][0][0].__setitem__(1, b"x"))
    if packet[3]:
        reject("missing normalized suffix row", lambda p: p[3][0][0].pop())
    if packet[4]:
        reject("changed returned original", lambda p: p[4][0].__setitem__(1, b"x"))
    gap = next((j for j, base in enumerate(packet[2]) if base[0][3][1] is None or base[1] and
                any(type(v) is bytes and v in catalogue.body_by_gap for v in base[1])), None)
    if gap is not None:
        reject("forged historical adjacency", lambda p: p[2][gap].__setitem__(2, bytes(32)))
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
    args = ap.parse_args()
    exercise(args.case, args.replay, args.delay, args.shards, args.all)
