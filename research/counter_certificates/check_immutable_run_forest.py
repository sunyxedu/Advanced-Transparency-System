"""Historical openings, independent adjacent transitions and exact rebuilding counts."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_static_rsa_vector import read as parameters
import external_prefix_caps as caps
import immutable_run_forest as forest


def costs(n, max_digit_bits=None):
    sizes = forest.capacity_ladder(n, max_digit_bits)
    scans = apertures = disclosed = 0
    for width, stop in zip(sizes, sizes[1:]):
        arrivals = n // width
        degree = stop // width
        # Every dyadic run is created exactly when the child count becomes an odd
        # multiple of its size. The full-rank block is the exception at a carry.
        for h in range(degree.bit_length()):
            q = 1 << h
            made = arrivals // q if q == degree else (arrivals // q) - (arrivals // (2*q))
            scans += made * q * h
            apertures += made * q
            disclosed += made * (q - 1)
    return dict(records=n, rank_capacities=sizes, sealed_run_slots=apertures,
                static_complement_scans=scans, old_children_in_transition_tapes=disclosed)


def rejected(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("accepted a different row or cutoff")


def check(backend, count, arities=None, max_digit_bits=None):
    p = forest.Profile(backend, sha256(b"historical immutable rows").digest(), count, arities=arities,
                       max_digit_bits=max_digit_bits)
    archive = forest.Archive(p)
    leaves, packets = [], []
    detached = p.pin(0, p.end)
    disclosed = observed_scans = observed_slots = 0
    for i in range(count):
        row = sha256(b"row record" + i.to_bytes(4, "big")).digest()
        leaves.append(row)
        cut, proof = archive.append(row)
        assert forest.advance(p, detached, row, proof) == cut
        detached = cut
        packets.append(proof)
        for _, runs in caps.decode(proof)[0]:
            q = 1 + sum(map(len, runs))
            disclosed += q - 1
            observed_slots += q
            observed_scans += q * (q.bit_length() - 1)
    if arities is None:
        counts = costs(count, max_digit_bits)
        assert (disclosed, observed_slots, observed_scans) == (counts["old_children_in_transition_tapes"],
                counts["sealed_run_slots"], counts["static_complement_scans"])
    openings = maximum = 0
    for n, cp in enumerate(archive.cuts):
        positions = range(n) if count <= 40 else sorted({0, n // 3, n // 2, n - 1}) if n else ()
        for i in positions:
            proof = archive.opening(n, i)
            assert forest.read(p, cp, i, proof) == leaves[i]
            maximum = max(maximum, len(caps.decode(proof)[2]))
            openings += 1
    selected = next(i for i, packet in enumerate(packets) if any(runs for _, runs in caps.decode(packet)[0]))
    altered = caps.decode(packets[selected])
    next(runs for _, runs in altered[0] if runs)[0][0] = bytes(32)
    rejected(lambda: forest.advance(p, archive.cuts[selected], leaves[selected], caps.encode(altered)))
    cp = archive.cuts[-1]
    altered = caps.decode(archive.opening(count, 0))
    altered[2][-1][-1] = bytes(32)
    rejected(lambda: forest.read(p, cp, 0, caps.encode(altered)))
    rejected(lambda: forest.read(p, archive.cuts[-2], 0, archive.opening(count, 0)))
    return dict(records=count, historical_openings=openings, adjacent_proofs=len(packets), rejected_controls=3,
                greatest_position_openings=maximum, old_digests_disclosed=disclosed, complement_scans=observed_scans)


if __name__ == "__main__":
    options = argparse.ArgumentParser()
    options.add_argument("parameters", type=Path)
    args = options.parse_args()
    public = parameters(args.parameters)
    result = dict(rsa_fingerprint=public.identity.hex(), full=check(public, 35), capped=check(public, 24, max_digit_bits=1),
                  mixed=check(public, 68, (4, 8, 4)), counts=[costs(1 << k) for k in (12, 20, 32, 48, 60)],
                  capped_counts=[costs(1 << 60, k) for k in (4, 8, 12)])
    print(json.dumps(result, indent=2))
