"""Pace a complete native source response over loopback TCP and independently verify actual signed history."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import socket
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, sleep

from build_raw_row_projection import ID, PAGE_ID
from check_original_gap_cold_cost import installed_paths
from check_shared_window_genesis import config
from native_link_inputs import ROOT
from packed_digit_runs import require


RECEIVER = Path(__file__).with_name("native_link_receiver.py").resolve()
RATES = (250000, 1000000, 4000000, 20000000, 0)


def send(stream, data, rate):
    origin = perf_counter_ns()
    chunks = 1
    if not rate:
        stream.sendall(data)
    else:
        size = min(65536, max(1000, rate // 250))
        chunks = 0
        for a in range(0, len(data), size):
            end = min(len(data), a + size)
            due = origin + end * 1000000000 // rate
            while (wait := due - perf_counter_ns()) > 0:
                sleep(wait / 1e9)
            stream.sendall(data[a:end])
            chunks += 1
    end = perf_counter_ns()
    stream.shutdown(socket.SHUT_WR)
    return origin, end, chunks


def measure(spec, wire, wire_hash, method, rate, cpu):
    area = Path(spec["area"])
    store = config("sabre")[0].parent
    public = installed_paths("sabre") | {Path("installed/row-pages"): PAGE_ID, Path("installed/row-single"): ID,
              Path("installed/index-ordinary"): store / "final-binary_issuances.id",
              Path("installed/index-grouped"): store / "final-registered_rows.id"}
    with TemporaryDirectory() as staging, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        wd = Path(staging)
        (wd / "work").mkdir()
        links = public | {Path("input/dates"): area / "dates", Path("input/req"): area / "req"}
        for dest, src in links.items():
            name = wd / dest
            name.parent.mkdir(exist_ok=True, parents=True)
            name.symlink_to(src.resolve(strict=True))
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(0.1)
        env = {**os.environ, "TMPDIR": str(wd / "work"), "PYTHONDONTWRITEBYTECODE": "1", "RAYON_NUM_THREADS": "1",
               "GOMAXPROCS": "1", "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1"}
        env.pop("RISC0_DEV_MODE", None)
        cmd = ["taskset", "-c", str(cpu), sys.executable, RECEIVER, str(server.getsockname()[1]), spec["role"], method]
        with subprocess.Popen(cmd, cwd=wd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            while True:
                try:
                    client, peer = server.accept()
                    break
                except TimeoutError:
                    if child.poll() is not None:
                        raise RuntimeError(child.stderr.read().decode())
            with client:
                require(peer[0] == "127.0.0.1", "unexpected source peer")
                client.settimeout(120)
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                require(client.recv(1) == b"R", "recipient not ready")
                sent, delivered, chunks = send(client, wire, rate)
            result, errors = child.communicate(timeout=180)
            if child.returncode:
                raise RuntimeError(errors.decode())
    out = json.loads(result)
    require(out["wire_bytes"] == len(wire) and out["wire_sha256"] == wire_hash
            and out["digest_sha256"] == spec["expected_digest"] and out["bodies_sha256"] == spec["expected_bodies"]
            and out["output_rows"] == spec["questions"] and out["output_refs"] == spec["returned_refs"],
            "original response/answers changed in transit or verification")
    begin = out["start_ns"]
    require(begin <= sent <= out["first_ns"] <= out["last_ns"] <= out["eof_ns"] <= out["done_ns"]
            <= out["rendered_ns"] and sent <= delivered, "incorrect monotonic timing order")
    out.update(ready_to_last=(out["last_ns"] - begin) * 1e-9, ready_to_verified=(out["done_ns"] - begin) * 1e-9,
               ready_to_rendered=(out["rendered_ns"] - begin) * 1e-9, send_seconds=(delivered - sent) * 1e-9,
               sends=chunks, handshake_to_send=(sent - begin) * 1e-9)
    return out


def summarize(records, methods, rates):
    result = {}
    for rate in rates:
        row = {}
        for method in methods:
            cases = [rec for rec in records if rec["method"] == method and rec["rate"] == rate]
            item = dict(bytes=cases[0]["wire_bytes"], trials=len(cases), receipt_bytes=cases[0]["work"]["receipt_bytes"])
            for k in ("ready_to_last", "ready_to_verified", "ready_to_rendered"):
                x = [v[k] for v in cases]
                item[k] = median(x)
                item[k + "_range"] = [min(x), max(x)]
            row[method] = item
        earliest_literal = min(v["ready_to_last_range"][0] for m, v in row.items() if m.startswith("literal"))
        for k, v in row.items():
            if not k.startswith("literal"):
                v["all_verified_before_fastest_literal_last"] = v["ready_to_verified_range"][1] < earliest_literal
                v["strict_margin_seconds"] = earliest_literal - v["ready_to_verified_range"][1]
        result[str(rate)] = row
    return result


def cell(n, name, spec, rates, repeats, cpu, phase):
    area = ROOT / phase / str(n) / name
    area.mkdir(exist_ok=True, parents=True)
    modes = {k: Path(v[0]).read_bytes() for k, v in spec["arms"].items()}
    hashes = {k: sha256(w).hexdigest() for k, w in modes.items()}
    trial_log = area / "observations.jsonl"
    # Only successfully authenticated original-output matches become reusable observations.
    existing = [json.loads(v) for v in trial_log.read_text().splitlines()] if trial_log.exists() else []
    for v in existing:
        require(v["wire_sha256"] == hashes[v["method"]] and v["cpu"] == cpu
                and v["bodies_sha256"] == spec["expected_bodies"], "incompatible previous network trial")
    seen = {(v["round"], v["method"], v["rate"]) for v in existing}
    seed = int.from_bytes(sha256(f"{n}/{name}".encode()).digest()[:8])
    rng = Random(seed)
    for rnd in range(repeats):
        order = list(rates)
        rng.shuffle(order)
        for speed in order:
            arms = list(modes)
            rng.shuffle(arms)
            for method in arms:
                if (rnd, method, speed) in seen:
                    continue
                v = measure(spec, modes[method], hashes[method], method, speed, cpu)
                v.update(round=rnd, method=method, rate=speed, cpu=cpu)
                with trial_log.open("a") as f:
                    f.write(json.dumps(v) + "\n")
                existing.append(v)
    rows = [v for v in existing if v["rate"] in rates and v["round"] < repeats]
    scores = summarize(rows, modes, rates)
    (area / "checked.json").write_text(json.dumps(dict(source=n, name=name, input=spec, cpu=cpu, repetitions=repeats,
                                                        rates=scores), indent=2) + "\n")
    print(n, name, len(rows), flush=True)


def run(sizes, roles, repeats, rates, cpus, phase="measured", cohorts=()):
    jobs = []
    for n in sizes:
        examples = json.loads((ROOT / "sources" / str(n) / "manifest.json").read_text())
        for name, spec in examples.items():
            if spec["role"] in roles and (not cohorts or spec["cohort"] in cohorts):
                jobs.append((n, name, spec))
    require(cpus and len(set(cpus)) == len(cpus) and all(i in os.sched_getaffinity(0) for i in cpus),
            "invalid verifier core assignment")
    def lane(idx):
        for n, name, spec in jobs[idx::len(cpus)]:
            cell(n, name, spec, rates, repeats, cpus[idx], phase)
    with ThreadPoolExecutor(max_workers=len(cpus)) as pool:
        futures = [pool.submit(lane, i) for i in range(min(len(jobs), len(cpus)))]
        for f in futures:
            f.result()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sizes", type=int, nargs="+", default=[464, 1024, 2048])
    ap.add_argument("--roles", nargs="+", choices=("ordinary", "grouped"), default=["ordinary", "grouped"])
    ap.add_argument("--rates", type=int, nargs="+", default=list(RATES))
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--cores", type=int, nargs="+", default=list(range(64, 76)))
    ap.add_argument("--phase", choices=("measured", "isolated"), default="measured")
    ap.add_argument("--cohorts", nargs="+", choices=("sparse", "popular", "few", "all"), default=[])
    a = ap.parse_args()
    require(a.repeats > 0 and all(v >= 0 for v in a.rates), "invalid network tariff")
    run(a.sizes, a.roles, a.repeats, a.rates, a.cores, a.phase, a.cohorts)
