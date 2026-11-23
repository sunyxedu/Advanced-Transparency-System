"""Match literal and stock-sealed SHA-gap transports on the same signed raw history, outputs and cache."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from build_raw_gap_guest import HOST
from check_extended_source_queries import questions
from check_raw_gap_service import prim
from check_shared_window_service import wanted
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flexible_gap_source as flex
from multihead_repair_receiver import best_transport, transport
import partial_raw_gap_service as primary
from partial_wasm_guard import ROOT
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import release


OUTPUT = Path("tmp/flexible-gap-archive-2026-11-23")


def cohort(s, role, dates, i, name):
    if name == "all":
        return s.requests[role]
    n = dates[i]
    if name == "few":
        freq = Counter(k for row in s.labels[:n] for k in set(row))
        absent = b"gap-proof-control-absent"
        rare = min(freq, key=lambda k: (freq[k], k)) if freq else absent
        popular = max(freq, key=lambda k: (freq[k], k)) if freq else absent
        q = []
        for t in range(i + 2):
            size, root, aux = release(role, s.views[role][t])
            for k, latest in ((rare, False), (popular, True), (absent, False)):
                q.append([t, size, root, k, 0, size, latest, aux])
        return q
    q = [x for x in questions(s, role, False) if x[0] <= i + 1]
    absent = b"gap-proof-control-absent"
    actual = next((sorted(row)[0] for row in s.labels[:n] if row), absent)
    for key in (absent, actual):
        aux = release(role, s.views[role][i + 1])[2]
        for last in (False, True):
            q.append([i + 1, n, s.tree.at(n).root, key, 0, n, last, aux])
    return q


def vector(values):
    return sha256(caps.encode([sha256(caps.encode(v)).digest() for v in values])).hexdigest()


def negative(s, role, dates, qs, packet, image, guard, installed, cached, facts):
    from copy import deepcopy
    failed = []
    def bad(label, questions, obj, rows):
        try:
            flex.read(s.trust, role, dates, questions, obj, image, HOST, guard, s.notes, row_cache=rows,
                      fact_cache=facts, installed_journal=installed)
        except (ValueError, AssertionError, EOFError):
            failed.append(label)
        else:
            raise AssertionError(label)
    p = list(packet)
    p[6] = b""
    if p[4]:
        new = p.copy()
        new[4] = bytes([p[4][0] ^ 1]) + p[4][1:]
        bad("changed hidden transition", qs, new, cached)
    if len(p) > 8 and p[8]:
        new = p.copy()
        new[8] = p[8][:-1]
        bad("incomplete catalogue selectors", qs, new, cached)
    if cached:
        altered = dict(cached)
        i = next(i for i, b in altered.items() if b)
        raw = altered[i]
        altered[i] = bytes([raw[0] ^ 1]) + raw[1:]
        bad("stale retained original", qs, p, altered)
    changed = deepcopy(qs)
    changed[-1] = [*changed[-1][:-1], bytes(32)]
    bad("changed old native pin", changed, p, cached)
    return failed


def full(s, role, dates, qs, sig, cache):
    end = dates[-1]
    rows = [row for i, row in enumerate(s.raw[:end]) if i not in cache]
    candidates = []
    for i in range(3):
        head = b"RGkeep01" if cache else b"RGfull01"
        obj = [head, sig, dates, i, genesis.record_tape(rows, i)]
        wire, codec = best_transport(obj)
        candidates.append((len(wire), codec, wire))
    nbytes, codec, wire = min(candidates)
    tag, signal, calendar, layout, tape = transport(wire)
    assert tag == (b"RGkeep01" if cache else b"RGfull01") and calendar == dates
    records = iter(genesis.records(tape, layout, len(rows)))
    reopened = [cache[i] if i in cache else next(records) for i in range(end)]
    assert next(records, None) is None
    result, _ = genesis.read_rows(s.trust, role, dates, qs, signal, reopened, s.reader, s.wasm, s.notes,
                                  through_terminal=True, transport_batch=256)
    return nbytes, codec, vector(result), reopened


def run(case, budget, *, local=False, paged=False):
    n = {"sabre": 464, "go": 144}[case]
    home, s, _ = prim(case, n)
    binary = home / ("b" + str(budget))
    base = home / (("p" if paged else "b") + str(budget))
    original = caps.decode((binary / "schedule").read_bytes())
    old, job, journal, tree, _ = primary.prepare(s.raw, original)
    dates = [v.size for v in s.views["ordinary"][1:]]
    pages = None
    if paged:
        from raw_gap_pages import Pages
        pages = Pages(old, job, dates)
        job, journal = pages.job, pages.journal
    assert job == (base / "native.job").read_bytes() and journal == (base / "native.journal").read_bytes()
    scheduled = flex.geometry(old)
    image = (ROOT / ("raw-gap-pages.id" if paged else "raw-gap.id")).read_text().strip()
    receipt = b""
    if tree.count:
        if local:
            assert journal == (base / "native.executed").read_bytes()
        else:
            receipt = (base / "native.receipt").read_bytes()
            assert verified_journal(HOST, image, base / "native.receipt") == journal
    guard = ROOT / case / "guard/check"
    profile = json.loads((guard.parent / "profile.json").read_text())
    assert profile["policy"] == s.trust.policy.hex() and sha256(guard.read_bytes()).hexdigest() == profile["sha256"]
    out = OUTPUT / (case + str(n)) / (("pages-" if paged else "") + ("local" if local else "stock"))
    out.mkdir(parents=True, exist_ok=True)
    prior = dates[-2]
    cached_indices = (dates.index(prior), len(dates) - 1)
    result = {}
    initial_cache = {}
    direct_checks = {}
    for i in cached_indices:
        end, cuts = dates[i], dates[:i + 1]
        sig = signed.prove(s.trust.origin, s.signature, s.tree, end, s.notes)
        for kind in ("ordinary", "grouped"):
            for name in ("sparse", "few", "all") if end == n else ("sparse", "few"):
                qs = cohort(s, kind, dates, i, name)
                wanted_rows = wanted(s, qs)
                gold = vector(wanted_rows)
                positions = {p for a in wanted_rows for p, _ in a}
                profiles = [("locally_executed" if local else "cold", {}, False, ())]
                if end == n and tree.count:
                    profiles.extend([("installed", {}, True, ()),
                                     ("cache-and-installed", initial_cache, True, ())])
                for mode, cached, installed, facts in profiles:
                    key = f"{kind}-{end}-{name}-{mode}"
                    choices = {}
                    for sparse in (False, True):
                        p = flex.make(s.raw, scheduled, tree, cuts, sig, positions, receipt, row_cache=cached,
                                      fact_cache=facts, installed=installed or local, sparse=sparse, pages=pages)
                        choices[sparse] = best_transport(p)
                    wire, codec = min(choices.values(), key=lambda v: len(v[0]))
                    active_journal = journal if installed or local else None
                    answers, stats, _ = flex.read(s.trust, kind, cuts, qs, transport(wire), image, HOST,
                                                 guard, s.notes, row_cache=cached, fact_cache=facts,
                                                 installed_journal=active_journal)
                    assert vector(answers) == gold
                    control = kind, end, name, bool(cached)
                    if control not in direct_checks:
                        direct_checks[control] = full(s, kind, cuts, qs, sig, cached)
                    literal_size, literal_codec, literal_hash, prior_data = direct_checks[control]
                    assert literal_hash == gold
                    item = dict(**stats, bytes=len(wire), codec=codec, same_cache_literal=literal_size,
                                literal_codec=literal_codec, answer_vector=gold, installed_journal_bytes=44 if installed else 0,
                                trusted_fact_digests_bytes=32 * len(facts),
                                all_geometry_bytes=len(choices[False][0]), selected_geometry_bytes=len(choices[True][0]),
                                applied_prefix_cache_records=len(cached), old_auxiliary_pins=len({q[0] for q in qs}))
                    if end == n and kind == "ordinary" and name == "few" and mode != "installed":
                        item["rejections"] = negative(s, kind, cuts, qs, transport(wire), image, guard, journal,
                                                      cached, facts)
                    if not cached:
                        previous = primary.delivery(s.raw, old, tree, end, positions, cuts, sig,
                                                    b"" if installed or local else receipt)
                        if pages is not None:
                            previous[0] = b"RGpage01"
                            previous[4], previous[5] = pages.prefix(sum(len(v[1]) for v in old[:end]))
                        old_wire, prior_codec = best_transport(previous)
                        old_answer, _ = primary.read(s.trust, kind, cuts, qs, transport(old_wire), image, HOST, guard,
                                                     s.notes, installed_journal=active_journal)
                        assert vector(old_answer) == gold
                        item.update(always_hide_then_overlay=len(old_wire), always_hide_codec=prior_codec)
                    if not local:
                        (out / (key + ".packet")).write_bytes(wire)
                    if end == prior and kind == "ordinary" and name == "sparse":
                        initial_cache = dict(enumerate(prior_data))
                    result[key] = item
                    print(key, stats["hidden"], len(wire), literal_size, flush=True)
    (out / "checked.json").write_text(json.dumps(dict(approved_image=image, journal=journal.hex(),
        stock_receipt_bytes=len(receipt), proving=not local and bool(tree.count), reports=result), indent=2) + "\n")


def fact_cache_roundtrip(case, budget):
    n = {"sabre": 464, "go": 144}[case]
    home, s, _ = prim(case, n)
    b = home / ("b" + str(budget))
    receipt = (b / "native.receipt").read_bytes()
    old, _, _, tree, _ = primary.prepare(s.raw, caps.decode((b / "schedule").read_bytes()))
    geom = flex.geometry(old)
    dates = [v.size for v in s.views["ordinary"][1:]]
    i = len(dates) - 2
    cuts = dates[:i + 1]
    sig = signed.prove(s.trust.origin, s.signature, s.tree, cuts[-1], s.notes)
    guard = ROOT / case / "guard/check"
    image = (ROOT / "raw-gap.id").read_text().strip()
    held = set()
    report = {}
    for name in ("sparse", "few"):
        qs = cohort(s, "ordinary", dates, i, name)
        gold = wanted(s, qs)
        returned = {p for a in gold for p, v in a}
        packet = flex.make(s.raw, geom, tree, cuts, sig, returned, receipt, fact_cache=held, sparse=name == "few")
        wire, codec = best_transport(packet)
        answers, stats, known = flex.read(s.trust, "ordinary", cuts, qs, transport(wire), image, HOST, guard,
                                          s.notes, fact_cache=held)
        assert vector(answers) == vector(gold)
        if name == "sparse":
            assert stats["receipt_bytes"] == len(receipt)
        else:
            assert stats["hidden"] and not stats["receipt_bytes"] and not stats["proof_frontier_bytes"]
        report[name] = dict(**stats, bytes=len(wire), codec=codec, stored_fact_bytes=32 * len(held))
        held.update(known)
    path = OUTPUT / (case + str(n)) / "stock" / "cached-facts.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("case", choices=("sabre", "go"))
    p.add_argument("budget", type=int)
    p.add_argument("--local", action="store_true", help="verify an already personally executed relation, without a seal")
    p.add_argument("--pages", action="store_true", help="use the independently verified stock page receipt")
    p.add_argument("--fact-cache", action="store_true", help="reuse only reachable facts learned in a prior real cold read")
    args = p.parse_args()
    if args.fact_cache:
        fact_cache_roundtrip(args.case, args.budget)
    else:
        run(args.case, args.budget, local=args.local, paged=args.pages)
