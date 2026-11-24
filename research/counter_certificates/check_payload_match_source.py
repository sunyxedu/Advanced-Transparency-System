"""Measure actual complete CARRY/BI first-reader payloads under matched old raw pins, including strong hash elision."""

import argparse
from copy import deepcopy
from dataclasses import astuple
from hashlib import sha256
import json
import os
from pathlib import Path
from resource import RUSAGE_CHILDREN, RUSAGE_SELF, getrusage
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from check_cochange_source import data
from check_extended_source_queries import questions
from check_payload_match_game import OUT
from check_shared_window_service import wanted
from check_temporal_subroot_source import enrollment, original_rows
import complete_carry_payload as carriage
from detached_graph_read import Trust
import external_prefix_caps as caps
import lifetime_fused_source as fused
from multihead_repair_receiver import best_transport, transport
from native_payload_peeling import plan, rank_bound, reduce_bound
from packed_digit_runs import require
import rank_batch_service as direct
import progressive_bi_source as progressive
from shared_window_genesis import record_tape


def rejection(fn):
    try:
        fn()
    except (ValueError, TypeError, KeyError, IndexError):
        return True
    raise AssertionError("accepted corrupted original payload")


def run(case, cohort):
    n = 144 if case == "go" else 464
    s, manifests, receipt = data(case, n)
    setup = enrollment(s, manifests, receipt)
    qs = s.requests["ordinary"] if cohort == "all" else questions(s, "ordinary", cohort == "popular")
    gold = wanted(s, qs)
    true_answer = sha256(caps.encode(gold)).hexdigest()
    configurations = [("elide", {}), ("elide-repeated", {}), ("held-order", {}), ("held-sorted", {}),
                      *(("held-buckets", {"step": t}) for t in (1, 16, 256)),
                      *((mode, {"back": offset}) for mode in ("split-literal", "peel", "predict") for offset in (0,2))]
    messages, details = {}, {}
    for mode, options in configurations:
        key = mode + (str(next(iter(options.values()))) if options else "")
        start = process_time()
        packet = carriage.build(s, manifests, setup, qs, mode, **options)
        producer = process_time() - start
        raw = caps.encode(packet)
        wrapped, scheme = best_transport(packet)
        assert caps.encode(transport(wrapped)) == raw
        messages[key] = wrapped
        details[key] = dict(bytes=len(wrapped), uncompressed=len(raw), payload=len(caps.encode(packet[-1])),
                            payload_compressed_alone=len(best_transport(packet[-1])[0]),
                            producer_cpu=producer, transport=scheme, verification=[])
    for repeat in range(3):
        order = list(messages)
        shift = repeat * 4
        for name in order[shift:] + order[:shift]:
            start = process_time()
            ans, stats = carriage.read(s.trust, s.host, s.notes, qs, transport(messages[name]))
            elapsed = process_time() - start
            require(ans == gold, "different original native results")
            details[name]["verification"].append(elapsed)
            details[name]["counts"] = stats
    for method in details.values():
        method["checker_cpu"] = median(method.pop("verification"))
    original, _ = direct.build(s, qs)
    bundle = [b"RBcold01", s.receipts["ordinary"].read_bytes(), s.signature, original]
    original_wire, method = best_transport(bundle)
    start = process_time()
    native, _ = direct.cold(s.trust, s.images["ordinary"], s.host, s.notes, qs, caps.encode(transport(original_wire)))
    native_cpu = process_time() - start
    assert list(native) == gold
    alternatives = fused.packed_choices(s, receipt.read_bytes(), s.signature, qs, allow_replay=True,
                                         public_calendar=[v.size for v in s.views['ordinary'][1:]])
    strict = {}
    for key, (scheme, encoded) in alternatives.items():
        authority = "canonical" if key == "raw-canonical" else "carry"
        start = process_time()
        got, _ = fused.read_projection(s.trust, s.host, s.notes, qs, encoded, authority=authority,
                                       mapper=(s.reader, s.wasm), public_calendar=[v.size for v in s.views['ordinary'][1:]])
        elapsed = process_time() - start
        require(list(got) == gold, "strong original source control returned different bodies")
        strict[key] = dict(bytes=len(encoded), checker_cpu=elapsed, codec=scheme)
    faults = []
    q = deepcopy(qs)
    q[0] = list(q[0])
    q[0][-1] = bytes(32)
    rejection(lambda: carriage.read(s.trust, s.host, s.notes, q, transport(messages["peel0"])))
    faults.append("different old BI root")
    grouped = [[i, n, r, k, lo, hi, last, s.views["grouped"][i].root] for i, n, r, k, lo, hi, last, _ in qs]
    group_answers, _ = carriage.read(s.trust, s.host, s.notes, grouped, transport(messages["peel0"]), role="grouped")
    require(group_answers == gold, "genuine original BG2 answer differs")
    grouped[0][-1] = bytes(32)
    rejection(lambda: carriage.read(s.trust, s.host, s.notes, grouped, transport(messages["peel0"]), role="grouped"))
    faults.append("different old BG2 root")
    q = [list(v) for v in qs]
    q[0][2] = bytes(32)
    rejection(lambda: carriage.read(s.trust, s.host, s.notes, q, transport(messages["peel0"])))
    faults.append("different old raw root")
    corrupt = transport(messages["peel0"])
    nonempty = next((i for i, v in enumerate(corrupt[-1][2]) if v), None)
    if nonempty is not None:
        v = corrupt[-1][2][nonempty]
        corrupt[-1][2][nonempty] = bytes([v[0] ^ 1]) + v[1:]
        rejection(lambda: carriage.read(s.trust, s.host, s.notes, qs, corrupt))
        faults.append("changed retained body bytes")
    corrupt = transport(messages["held-buckets256"])
    if corrupt[-1][1]:
        length, count, encoded = corrupt[-1][1][0]
        corrupt[-1][1][0] = [length, count, encoded + b"x"]
        rejection(lambda: carriage.read(s.trust, s.host, s.notes, qs, corrupt))
        faults.append("noncanonical candidate pool")
    out = dict(case=case, cohort=cohort, actual_raw_rows=n, signed_size=s.sources["ordinary"][2],
               source_kind="genuine original CARRY with identical original BI and old raw questions",
               original_receipt_bytes=receipt.stat().st_size, original_receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),
               questions=len(qs), returned=sum(map(len, gold)), returned_uncompressed_bytes=sum(len(v) for row in gold for _,v in row),
               distinct_original_positions=len({p for row in gold for p,_ in row}),
               distinct_original_contents=len({v for row in gold for _,v in row}), checked_answer=true_answer, denied=faults,
               native_bi=dict(bytes=len(original_wire), transport=method, checker_cpu=native_cpu), modes=details,
               original_source_alternatives=strict)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (case + "-" + cohort + ".json")).write_text(json.dumps(out, indent=2) + "\n")
    print(case, cohort, {k:(v["bytes"], round(v["checker_cpu"], 4)) for k,v in details.items()},
          "strong direct original", len(original_wire), flush=True)


def certify_count(case, cohort):
    n = 144 if case == "go" else 464
    s, manifests, evidence = data(case, n)
    setup = enrollment(s, manifests, evidence)
    _, verified, rows, _ = original_rows(s.trust, s.host, s.notes, setup)
    qs = s.requests["ordinary"] if cohort == "all" else questions(s, "ordinary", cohort == "popular")
    _, places = carriage.positions(rows, qs)
    table, bodies = carriage.aliases([s.raw[p] for p in places])
    ids, d = carriage.alias_ids(table, len(places))
    owner = dict(zip(places, ids, strict=True))
    gates = carriage.anchors(verified, rows)
    supports = [{owner[p] for p in g.positions if p in owner} for g in gates]
    lower, upper, parts = reduce_bound(d, supports)
    achieved = sum(e is not None for _, e in plan(d, supports))
    assert achieved <= upper <= rank_bound(d, supports) and lower <= upper and d == len(bodies)
    result = dict(raw_rows=n, queries=len(qs), distinct=d, actual_single_unknowns=achieved,
                  verified_lower=max(achieved, lower), verified_upper=upper, gf2_rank=rank_bound(d, supports),
                  decomposition=parts, checked_issuer=sha256(evidence.read_bytes()).hexdigest())
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT / (case + "-" + cohort + "-limits.json")).write_text(json.dumps(result, indent=2) + "\n")
    print(result, flush=True)


def inclusive_cpu():
    child = getrusage(RUSAGE_CHILDREN)
    return process_time() + child.ru_utime + child.ru_stime


def image_hwm():
    # Linux /proc reports the current executable's address space, excluding an earlier exec image's peak.
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1])
    return None


def detached_receiver():
    """The initial directory contains just the request, public configuration and current message."""
    public, image, calendar, method = caps.decode(Path("configuration").read_bytes())
    trust = Trust(*public)
    host, notes = Path("stock").resolve(), Path("notes").resolve()
    mapper = Path("driver").resolve(), Path("wasm").resolve()
    before, cpu = perf_counter(), inclusive_cpu()
    requests = caps.decode(Path("questions").read_bytes())
    message = Path("packet").read_bytes()
    if method == "projection":
        answers, _ = carriage.read(trust, host, notes, requests, transport(message))
    elif method in ("BI-ranked", "BI-full-replay"):
        answers = progressive.cold_read(trust, image, host, notes, mapper, requests, message)
    else:
        authority = "canonical" if method == "raw-canonical" else "carry"
        answers, _ = fused.read_projection(trust, host, notes, requests, message, authority=authority,
                                          mapper=mapper, public_calendar=calendar)
    ready_wall, ready_cpu = perf_counter() - before, inclusive_cpu() - cpu
    ready_hwm = image_hwm()
    answer = sha256(caps.encode(answers)).hexdigest()
    print(json.dumps(dict(ready_wall=ready_wall, ready_cpu=ready_cpu, delivered_wall=perf_counter()-before,
                          delivered_cpu=inclusive_cpu()-cpu, answer=answer,
                          ready_image_hwm_kib=ready_hwm, delivered_image_hwm_kib=image_hwm(),
                          python_peak_kib=getrusage(RUSAGE_SELF).ru_maxrss,
                          largest_child_peak_kib=getrusage(RUSAGE_CHILDREN).ru_maxrss)))


def detached(case, cohort):
    n = 144 if case == "go" else 464
    s, manifests, receipt = data(case, n)
    setup = enrollment(s, manifests, receipt)
    qs = s.requests["ordinary"] if cohort == "all" else questions(s, "ordinary", cohort == "popular")
    wanted_hash = sha256(caps.encode(wanted(s, qs))).hexdigest()
    calendar = [v.size for v in s.views["ordinary"][1:]]
    alternatives = fused.packed_choices(s, receipt.read_bytes(), s.signature, qs, allow_replay=True,
                                         public_calendar=calendar)
    methods = {name:(name, wire) for name, (_, wire) in alternatives.items()}
    original, _ = direct.build(s, qs)
    cert = s.receipts["ordinary"].read_bytes()
    methods["BI-ranked"] = "BI-ranked", best_transport([b"RBcold01", cert, s.signature, original])[0]
    replays = [best_transport([b"PBreplay1", cert, s.signature, [calendar, k, record_tape(s.raw[:n], k)]])[0]
               for k in range(3)]
    methods["BI-full-replay"] = "BI-full-replay", min(replays, key=len)
    for name, mode, options in [("literal-body", "elide-repeated", {}), ("peel-last", "peel", {"back":0}),
                                ("peel-third-last", "peel", {"back":2}),
                                ("residual-literal", "split-literal", {"back":2}), ("modal-byte", "predict", {"back":0}),
                                ("held-sorted", "held-sorted", {}), ("held-buckets1", "held-buckets", {"step":1}),
                                ("held-buckets256", "held-buckets", {"step":256})]:
        packet = carriage.build(s, manifests, setup, qs, mode, **options)
        methods[name] = "projection", best_transport(packet)[0]
    samples = {k: [] for k in methods}
    script = Path(__file__).resolve()
    with TemporaryDirectory() as td:
        directory = Path(td)
        for key, path in [("stock", s.host), ("notes", s.notes), ("driver", s.reader), ("wasm", s.wasm)]:
            (directory / key).symlink_to(Path(path).resolve(strict=True))
        (directory / "questions").write_bytes(caps.encode(qs))
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        environment.pop("RISC0_DEV_MODE", None)
        order = list(methods)
        for repetition in range(3):
            offset = repetition * ((len(order) + 1) // 3)
            for name in order[offset:] + order[:offset]:
                method, packet = methods[name]
                (directory / "configuration").write_bytes(caps.encode([astuple(s.trust), s.images["ordinary"], calendar, method]))
                (directory / "packet").write_bytes(packet)
                got = subprocess.run([sys.executable, str(script), "receiver"], cwd=directory, env=environment,
                                     capture_output=True, check=False)
                require(got.returncode == 0, got.stderr.decode(errors="replace"))
                result = json.loads(got.stdout)
                require(result.pop("answer") == wanted_hash, "isolated reader disagrees with the original answer")
                samples[name].append(result)
    summary = {}
    for name, runs in samples.items():
        authority = ("canonical replay" if name == "raw-canonical" else
                     "original BI receipt" if name in ("BI-ranked", "BI-full-replay") else "original CARRY receipt")
        summary[name] = dict(bytes=len(methods[name][1]), runs=runs, authority=authority,
                             median={k:median(r[k] for r in runs) for k in runs[0]})
    output = dict(case=case, n=n, cohort=cohort, questions=len(qs), signed_size=s.sources["ordinary"][2],
                  answer=wanted_hash, cpu_affinity=sorted(os.sched_getaffinity(0)), receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),
                  timing="query and complete packet read from local files through verified answers; delivered adds CBOR serialization and answer SHA",
                  methods=summary)
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT / (case + "-" + cohort + "-detached.json")).write_text(json.dumps(output, indent=2) + "\n")
    print(case, cohort, [(k, v["bytes"], round(v["median"]["delivered_cpu"], 4)) for k, v in summary.items()], flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["receiver"]:
        detached_receiver()
        raise SystemExit(0)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case", choices=("go", "sabre"))
    ap.add_argument("cohort", choices=("rare", "popular", "all"))
    selection = ap.add_mutually_exclusive_group()
    selection.add_argument("--bounds-only", action="store_true")
    selection.add_argument("--detached", action="store_true")
    a = ap.parse_args()
    cores = sorted(os.sched_getaffinity(0))
    core = (("go", "sabre").index(a.case) * 3 + ("rare", "popular", "all").index(a.cohort)) % len(cores)
    os.sched_setaffinity(0, {cores[core]})
    if a.bounds_only:
        certify_count(a.case, a.cohort)
    elif a.detached:
        detached(a.case, a.cohort)
    else:
        run(a.case, a.cohort)
