"""Check W-sampled BI descriptors against real old releases, original signed rows and native controls."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from check_extended_source_queries import native as indexed_packet
from check_extension_crossover import brotli_bytes
from check_shared_native_histories import ROOT as CONTROL, obtain, querysets
from check_shared_window_service import wanted
import external_prefix_caps as caps
from native_crossover_reader import carriage
import rank_batch_service as indexed
from semantic_cut_replay import positions
from semantic_cut_schedule import frontier
import semantic_cut_service as service
import shared_native_histories as full
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import original_source


ROOT = Path("tmp/semantic-cut-replay-2026-11-23")


def decode(wire):
    return caps.decode(brotli_bytes(wire[4:], compress=False)) if wire.startswith(b"QXbr") else codec.decode(wire)


def digest(answers):
    return [sha256(caps.encode(a)).digest() for a in answers]


def check_negative(s, qs, packet):
    rejected = []
    def trial(label, q, p):
        try:
            service.read(s.sources["ordinary"], q, p, s.trust, s.reader, s.wasm)
        except (ValueError, AssertionError):
            rejected.append(label)
        else:
            raise AssertionError(label)
    if qs:
        changed = deepcopy(qs)
        changed[-1] = [*changed[-1][:-1], bytes(32)]
        trial("old auxiliary pin", changed, packet)
        changed = deepcopy(qs)
        changed[-1] = [*changed[-1][:2], bytes(32), *changed[-1][3:]]
        trial("old raw pin", changed, packet)
    if packet[3]:
        p = deepcopy(packet)
        p[3][-1] = p[3][-1][:-1]
        trial("missing native directory material", qs, p)
    if packet[4]:
        p = deepcopy(packet)
        replacement = next(v for v in s.raw if v != p[4][0])
        p[4][0] = replacement
        trial("changed mapped raw data", qs, p)
        p = deepcopy(packet)
        p[4].pop()
        trial("truncated necessary mapper prefix", qs, p)
    if packet[5]:
        p = deepcopy(packet)
        p[5][0] += b"!"
        trial("changed unreplayed output bytes", qs, p)
    p = deepcopy(packet)
    p[6] += bytes(32)
    trial("unused raw sibling", qs, p)
    return rejected


def controls(s, folder, cohort, reqs, gold):
    if cohort == "crossing-doubletons":
        claim = indexed_packet(s, "ordinary", reqs)
        z, b, _ = carriage(claim)
        wire = min(z, b, key=len)
        tag, cert, signed, body = decode(wire)
        answers, _ = indexed.cold(s.trust, s.images["ordinary"], s.host, s.notes, reqs,
                                  caps.encode([tag, cert, caps.decode(signed), body]))
        assert digest(answers) == gold
        return dict(indexed_directory_bytes=len(wire))
    summary = json.loads((folder / "native/checked.json").read_text())[cohort]
    size, mode = min((values["cold"], mode) for mode, values in summary.items() if "cold" in values)
    path = folder / "native" / (cohort + "-" + mode)
    wire = min((path.with_suffix(ext).read_bytes() for ext in (".sw", ".br")), key=len)
    tag, cert, signed, body = decode(wire)
    assert len(wire) == size and tag == b"QXfullB1"
    auth = original_source("ordinary", s.trust, s.images["ordinary"], s.host, s.notes,
                           caps.encode([cert, caps.decode(signed)]))
    assert digest(full.read(auth, reqs, body)) == gold
    out = dict(native_full_key_bytes=size)
    if cohort == "all":
        base = folder / "full-original-controls"
        wire = min(((base / ("original-directory." + ext)).read_bytes() for ext in ("sw", "br11")), key=len)
        tag, cert, signed, body = decode(wire)
        answers, _ = indexed.cold(s.trust, s.images["ordinary"], s.host, s.notes, reqs,
                                  caps.encode([tag, cert, caps.decode(signed), body]))
        assert digest(answers) == gold
        out["indexed_directory_bytes"] = len(wire)
        wire = min(((base / ("original-genesis." + ext)).read_bytes() for ext in ("sw", "br11")), key=len)
        payload = genesis.TAG + wire[3:4] + brotli_bytes(wire[4:], compress=False) if wire.startswith(b"GRB") else wire
        answers, work = genesis.read(s.trust, "ordinary", [v.size for v in s.views["ordinary"][1:]],
                                     reqs, payload, s.reader, s.wasm, s.notes, transport_batch=256)
        assert digest(answers) == gold
        out.update(genesis_bytes=len(wire), genesis_rows=work["source_records"])
    return out


def crossing(s, dates):
    all_names = {k for row in s.labels for k in row}
    truth = service.occurrences(s.labels, all_names)
    selected = []
    for k, bits in truth.items():
        if bits.bit_count() == 2:
            first, last = positions(bits)
            if any(first < d <= last for d in dates[:-1]):
                selected.append(k)
    qs = []
    for k in sorted(selected):
        for i, view in enumerate(s.views["ordinary"]):
            for latest in (False, True):
                qs.append([i, view.size, view.raw, k, 0, view.size, latest, view.mapping])
    assert qs
    return qs, digest(wanted(s, qs))


def run(case, n, first):
    s = obtain(case, n)
    folder = CONTROL / (case + str(n))
    dest = ROOT / (case + str(n)) / ("" if first else "outer")
    dest.mkdir(exist_ok=True, parents=True)
    dates = [v.size for v in s.views["ordinary"][1:]]
    indices = {d: i for i, d in enumerate(dates, 1)}
    result = {}
    cohorts = querysets(s, case, n)
    cohorts["crossing-doubletons"] = crossing(s, dates)
    for label, (qs, gold) in cohorts.items():
        windows = {}
        for _, _, _, key, lo, hi, last, _ in qs:
            windows.setdefault(key, []).append((lo, hi, last))
        truth = service.occurrences(s.labels, windows)
        choices = frontier(n, dates[:-1], {k: tuple(positions(v)) for k, v in truth.items()}, windows, first=first)
        plans = {}
        schedules = []
        for w in range(len(dates)):
            t, chosen = choices.plan(w)
            epochs = tuple(indices[d] for d in [*chosen, n])
            schedules.append(dict(extra_budget=w, chosen_dates=chosen, first_stop=t))
            if epochs in plans:
                assert t == plans[epochs]["replayed"]
                continue
            p = service.build(s, qs, epochs, first=first)
            z, b, _ = carriage([b"SCcold01", s.receipts["ordinary"].read_bytes(), s.signature, p])
            wire = min(z, b, key=len)
            (dest / (label + "-" + "-".join(map(str, epochs)) + ".packet")).write_bytes(wire)
            answers, metrics = service.cold(s.trust, s.images["ordinary"], s.host, s.notes, qs, decode(wire),
                                            s.reader, s.wasm, samples=epochs)
            assert digest(answers) == gold and t == metrics["replayed"]
            plans[epochs] = dict(**metrics, cold_bytes=len(wire), warm_bytes=len(codec.encode(p)[0]),
                                 receipt_bytes=s.receipts["ordinary"].stat().st_size,
                                 rejections=check_negative(s, qs, p))
        result[label] = dict(queries=len(qs), keys=len(windows), schedules=schedules,
                             checks=[dict(epochs=epochs, **record) for epochs, record in plans.items()],
                             controls=controls(s, folder, label, qs, gold),
                             answer_vector_sha256=sha256(caps.encode(gold)).hexdigest())
        print(case, label, [(k, r["replayed"], r["cold_bytes"]) for k, r in plans.items()], flush=True)
    report = dict(case=case, size=n, first_disclosed=first, issued=dates, signed_size=s.sources["ordinary"][2],
                  signed_root=s.sources["ordinary"][3].hex(), cohorts=result)
    (dest / "checked.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("case", choices=("go", "sabre"))
    p.add_argument("--outer", action="store_true", help="leave the first occurrence inside the opaque original terminal")
    args = p.parse_args()
    run(args.case, 144 if args.case == "go" else 464, not args.outer)
