"""Interleave scalar, checked-reuse, and SIMD verification on the same complete signed responses."""

import argparse
import os
from pathlib import Path
from statistics import median
from subprocess import run
from tempfile import TemporaryDirectory
from time import perf_counter

from check_source_receipt_transport import AREA, BIN, digest, encode, record, verify
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import unpack
from time_source_receipt_transport import cases, cpu


def rotate(jobs, index):
    slot = index % len(jobs)
    order = jobs[slot:] + jobs[:slot]
    return list(reversed(order)) if index % 2 == 0 else order


def capture(rows, name, elapsed, spent, native=None):
    row = rows.setdefault(name, dict(wall_ms=[], cpu_ms=[], native_ms=[]))
    row["wall_ms"].append(1000 * elapsed)
    row["cpu_ms"].append(1000 * spent)
    if native is not None:
        row["native_ms"].append(native / 1e6)


def owner(folder, arms, rounds):
    metrics, prices, streams = {}, {}, {}
    original = folder / "original"
    original.write_bytes(unpack(arms["original"][0])[1])
    for tag, (packet, _) in arms.items():
        streams[tag] = unpack(packet)[1]
    for trial in range(-1, rounds):
        for tag in rotate(list(arms), trial):
            wire = streams[tag]
            start = perf_counter()
            work = cpu()
            if tag != "original":
                bank = arms[tag][1]
                target = folder / "encoded"
                cmd = ([BIN, "pack-bank", "positions", "radix", bank] if bank else
                       [BIN, "pack", tag, "radix"])
                run([*cmd, original, target], check=True, capture_output=True,
                    env={**os.environ, "ATS_PACK_NATIVE_BATCH": "1"})
                assert target.read_bytes() == wire
            encode_time = perf_counter() - start
            encode_cpu = cpu() - work
            start = perf_counter()
            compressed, codec = best_transport(wire)
            compression_time = perf_counter() - start
            new_price = {"raw": len(wire), "compressed": len(compressed), "codec": codec}
            if tag in prices:
                assert new_price == prices[tag]
            prices[tag] = new_price
            if trial >= 0:
                capture(metrics, tag+"-native-encoding", encode_time, encode_cpu)
                metrics.setdefault(tag+"-try-four-codecs-ms", []).append(1000 * compression_time)
    return {"prices": prices, "samples": metrics}


def isolated(folder, cfg, questions, raw_wire, method, image, arms, rounds):
    raw_questions = [q[:7] for q in questions]
    gold = verify(cfg, raw_questions, "raw", raw_wire, folder)[0]
    expected = None
    native, app = {}, {}
    jobs = [("original", "stock"), ("original", "batch"), ("forward", "batch"),
            ("positions", "batch"), ("state", "batch"), ("public", "batch")]
    paths = {}
    for tag, (wire, _) in arms.items():
        paths[tag] = folder / (tag + ".input")
        paths[tag].write_bytes(unpack(wire)[1])
    for trial in range(-1, rounds):
        for tag, hashing in rotate(jobs, trial):
            wire, bank = arms[tag]
            journal = folder / "journal"
            cmd = [BIN, "verify", "receipt" if tag == "original" else "packet", hashing,
                   image, paths[tag], journal, *([bank] if bank else [])]
            start, work = perf_counter(), cpu()
            proc = run(cmd, check=True, capture_output=True)
            wall, spent = perf_counter()-start, cpu()-work
            content = journal.read_bytes()
            if expected is None:
                expected = content
            assert content == expected
            name = tag + "-" + hashing
            if trial >= 0:
                capture(native, name, wall, spent, int(proc.stdout.split()[1]))
            work = cpu()
            actual, elapsed = verify(cfg, questions, method, wire, folder, bank=bank,
                                     integrated=True, hash_cache=hashing)
            spent = cpu()-work
            assert actual == gold
            if trial >= 0:
                capture(app, name, elapsed, spent)
        work = cpu()
        actual, elapsed = verify(cfg, raw_questions, "raw", raw_wire, folder)
        assert actual == gold
        if trial >= 0:
            capture(app, "raw", elapsed, cpu()-work)
    return dict(original_journal_sha256=digest(expected), signed_answer_sha256=digest(encode(gold)),
                native=native, full=app, bytes={k: len(w) for k, (w, _) in arms.items()},
                raw_bytes=len(raw_wire))


def run_case(label, core, rounds):
    os.sched_setaffinity(0, {core})
    for case, _, cfg, qs, raw, method, image, arms in cases():
        if case != label:
            continue
        dest = AREA / "timings" / case
        with TemporaryDirectory(dir=dest) as path:
            folder = Path(path)
            result = isolated(folder, cfg, qs, raw, method, image, arms, rounds)
            result["owner"] = owner(folder, arms, min(rounds, 5))
        result.update(core=core, rounds=rounds, image=image)
        record(dest / "batches.json", result)
        print(case, {k: round(median(v["native_ms"]), 2) for k, v in result["native"].items()})
        return
    raise ValueError("unknown genuine source panel")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("label")
    parser.add_argument("--core", type=int, required=True)
    parser.add_argument("--rounds", type=int, default=9)
    args = parser.parse_args()
    run_case(args.label, args.core, args.rounds)
