"""Interleave one-core original Go observer processes, excluding receipt checks and tape construction."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from random import Random
from statistics import median
from struct import pack
import subprocess
from time import perf_counter

from check_shared_native_histories import obtain
import external_prefix_caps as caps
import memchr_wasm_guard as dense
import sparse_memchr_wasm_guard as sparse


NEEDLES = (10, 32)


def inputs(rows, classes):
    original = BytesIO()
    original.write(pack("<II", len(rows), sum(map(len, rows))))
    compared, _ = dense._header(rows, NEEDLES)
    parts = {"sparse-classes": BytesIO(), "sparse-literals": BytesIO()}
    for obj in parts.values():
        obj.write(pack("<IIB", len(rows), sum(map(len, rows)), len(NEEDLES)) + bytes(NEEDLES))
    for row, mask, (_, groups) in zip(rows, classes, sparse.from_classes(rows, classes), strict=True):
        original.write(pack("<I", len(row)) + row + bytes([1]) * ((len(row) + 64) // 64))
        censored = bytes(value if tag == dense.EXACT else 0 for value, tag in zip(row, mask))
        compared.write(pack("<I", len(row)) + censored + mask)
        for role, seq in [("sparse-classes", groups), ("sparse-literals", [(dense.EXACT, row)] if row else [])]:
            out = parts[role]
            out.write(pack("<II", len(row), len(seq)))
            for tag, val in seq:
                out.write(pack("<BI", tag, len(val) if tag == dense.EXACT else val))
                if tag == dense.EXACT:
                    out.write(val)
    return {"stock-literals": (dense.ROOT / "build/check", original.getvalue(), 0),
            "dense-classes": (dense.ROOT / "check", compared.getvalue(), 0),
            **{k: (sparse.ROOT / "check", v.getvalue(), 8 * len(sparse.STATS)) for k, v in parts.items()}}


def run(n, repeats, cpu):
    assert cpu in os.sched_getaffinity(0)
    os.sched_setaffinity(0, {cpu})
    source = obtain("go", n)
    masks = caps.decode((dense.ROOT / str(n) / "classes.cbor").read_bytes())
    modes = inputs(source.raw, masks)
    trials = {k: [] for k in modes}
    reference = None
    rng = Random(6120 + n)
    for rep in range(repeats + 1):
        order = list(modes)
        rng.shuffle(order)
        for k in order:
            binary, tape, trailer = modes[k]
            start = perf_counter()
            r = subprocess.run([binary, "check"], input=tape, capture_output=True, check=True)
            seconds = perf_counter() - start
            result = r.stdout[:-trailer] if trailer else r.stdout
            if reference is None:
                reference = result
            assert result == reference
            if rep:
                trials[k].append(seconds)
    record = dict(rows=n, cpu=cpu, digest=sha256(reference).hexdigest(),
                  seconds=trials, medians={k: median(v) for k, v in trials.items()},
                  input_bytes={k: len(v[1]) for k, v in modes.items()})
    (sparse.ROOT / str(n) / "timings.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("size", choices=(144, 49152), type=int)
    p.add_argument("--cpu", type=int, default=71)
    p.add_argument("--repeats", type=int, default=5)
    args = p.parse_args()
    run(args.size, args.repeats, args.cpu)
