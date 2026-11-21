"""Check original RFC membership and all pairs of published cutoffs using shared boundary witnesses."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import external_prefix_caps as caps
import rfc_peak_boundary as peaks
from rfc_catalog_query import consistency_path, verify_consistency
from source_public_sample import load


def archive(rows, sizes, factor=1):
    log = peaks.Archive(sha256(b"RFC boundary validation").digest(), len(rows), factor)
    log.publish()
    for i, raw in enumerate(rows, 1):
        log.append(raw)
        if i in sizes:
            log.publish()
    return log


def standard_path(m, n, packet):
    if not m or m == n:
        return ()
    k, start, height = peaks.peak_for(n, m-1)
    old, new, local = caps.decode(packet)
    suffix = old[1][0][1]
    new_peaks = new[0]
    x = m - start
    # RFC's outer descent has already turned off the "known old root" flag
    # after it passes a preceding peak. A local left-edge terminal then needs it explicitly.
    path = [suffix] if k and x.bit_count() == 1 else []
    path.extend(local)
    if k + 1 < len(new_peaks):
        path.append(peaks.fold(new_peaks[k+1:]))
    path.extend(reversed(new_peaks[:k]))
    return tuple(path)


def check(rows, sizes, reference=None, *, factor=1):
    a = archive(rows, sizes, factor)
    checks = positions = 0
    for n, new in a.heads.items():
        tree = a.tree.at(n)
        if reference is not None:
            assert new.raw == reference.at(n).root
        for m, old in a.heads.items():
            if m > n:
                continue
            packet = a.consistency(m, n)
            peaks.check_consistency(a.context, old, new, packet)
            native = standard_path(m, n, packet)
            assert native == consistency_path(tree, m)
            verify_consistency(m, n, old.raw, new.raw, native)
            checks += 1
        for i in range(n):
            peaks.check_position(a.context, factor, new, i, rows[i], a.position(n, i))
            positions += 1
    return dict(records=len(rows), published=len(a.heads), original_consistency_pairs=checks,
                historical_positions=positions, unique_nontrivial_boundaries=len(a.local),
                cached_alignment_statements=len(a.shortcut),
                largest_shortcut=max((len(path) for _, path in a.shortcut.values()), default=0))


def controls():
    rows = [bytes([i]) for i in range(16)]
    native = archive(rows, {5, 8, 13, 15})
    fork = archive([b"changed", *rows[1:]], {5, 13})
    for m, n in ((5, 8), (13, 15)):
        packet = caps.decode(native.consistency(m, n))
        k, _, _ = peaks.peak_for(n, m-1)
        packet[0] = fork.row(m, k)
        try:
            peaks.check_consistency(native.context, fork.heads[m], native.heads[n], caps.encode(packet))
        except ValueError:
            continue
        raise AssertionError("accepted divergent original prefixes")
    try:
        peaks.check_position(native.context, native.factor, native.heads[13], 3, b"different", native.position(13, 3))
    except ValueError:
        return 3
    raise AssertionError("accepted a different raw leaf")


def sparse_sizes(limit):
    # Include heads on both sides of complete and irregular boundaries.
    return {n for n in (1, 3, 7, 8, 9, 12, 13, 15, 17, 31, 32, 41, 63, 64, 89, 127, 128, 175, limit) if n <= limit}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--verifier", type=Path)
    parser.add_argument("--ct-log", choices=("sabre", "argon"))
    args = parser.parse_args()
    if args.corpus:
        sample = load(args.corpus.read_bytes(), args.verifier, args.ct_log)
        assert sample.base == 0
        limit = min(192, sample.end)
        result = check(sample.slice(0, limit), sparse_sizes(limit), sample.tree)
        result["authenticated_sample_size"] = sample.end
    else:
        raw = [sha256(i.to_bytes(8, "big")).digest() for i in range(256)]
        result = dict(dense=check(raw[:96], set(range(97))), sparse=check(raw, sparse_sizes(256)),
                      large_factor=check(raw[:64], sparse_sizes(64), factor=4), rejected_controls=controls())
    print(json.dumps(result, indent=2))
