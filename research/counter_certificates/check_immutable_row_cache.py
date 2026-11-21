"""Exact cost of old-row multiproofs and a bounded cache on checked historical transitions."""

from fractions import Fraction
from hashlib import sha256
from itertools import combinations
import json
from random import Random

import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from immutable_row_cache import PrefixCache, expected_siblings
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
import versioned_slot_log as log


def digest_rows(size):
    archive = Directory(TreeHash, True)
    for i in range(size):
        archive.append_leaf(TreeHash.leaf(i.to_bytes(8, "big")))
    return archive


def exact_counts():
    seen, cutoffs = 0, 0
    for n in range(1, 13):
        archive = digest_rows(n)
        for population in {tuple(range(n)), tuple(range(0, n, 2)), tuple(range(n // 3, n))}:
            for batch in range(1, len(population) + 1):
                counted = [len(log.row_frontier(archive, n, selected))
                           for selected in combinations(population, batch)]
                assert Fraction(sum(counted), len(counted)) == expected_siblings(n, population, batch)
                seen += len(counted)
                cutoffs += 1
    return {"subsets": seen, "expectations": cutoffs}


def check_binding():
    archive = digest_rows(11)
    warm = archive.at(8)
    roots = tuple(warm.subroot(i, 2) for i in range(0, 8, 2))
    cache = PrefixCache(8, warm.root, roots)
    current = archive.at(11)
    bridge = consistency_path(current, 8)
    positions = (0, 2, 3)
    leaves = {i: warm.subroot(i, 1) for i in positions}
    wire = cache.open(warm, positions)
    assert cache.check(11, current.root, bridge, leaves, wire) == 2
    controls = (lambda: PrefixCache(8, warm.root, tuple(reversed(roots))),
                lambda: cache.check(11, current.root, (), leaves, wire),
                lambda: cache.check(11, current.root, bridge, {**leaves, 3: leaves[2]}, wire),
                lambda: cache.check(11, current.root, bridge, leaves, wire + (roots[0],)))
    for invalid in controls:
        try:
            invalid()
        except ValueError:
            continue
        raise AssertionError("accepted a different row or prefix")
    return len(controls)


def actual_transitions(width, batch, payload_tag):
    rng = Random(3789)
    keys = [f"slot-{i}".encode() for i in range(width - 2)]
    updates = keys.copy()
    rng.shuffle(updates)
    labels = [[key] for key in keys + updates]
    rows = [caps.encode([group, i, sha256(payload_tag + i.to_bytes(4, "big")).digest()])
            for i, group in enumerate(labels)]
    raw = Directory(TreeHash, True)
    for row in rows:
        raw.append_leaf(TreeHash.leaf(row))
    policy = sha256(b"slot-history-key-v1").digest()
    profile = log.Profile(b"immutable-row-cache", policy, sha256(b"no persistent mapper state").digest(),
                          bits=3, depth=4, capacity=12)
    archive = log.Archive(profile, raw, rows)
    cut = archive.cut

    def append(stop):
        nonlocal cut
        src, heads = manifest.make(policy, cut.size, rows[cut.size:stop], labels[cut.size:stop], tree_catalogue=True)
        frame = log.SourceFrame(cut.continuation, cut.continuation, src.statement())
        packet = archive.append(frame, src, heads)
        cut = log.verify(profile, cut, frame, packet)
        assert cut == archive.cut and cut.raw == raw.at(stop).root
        return caps.decode(packet)

    append(len(keys))
    assert cut.row_count == width
    warm = archive.rows.at(width)
    caches = {}
    for size in (1, 4, 16, 64):
        if size <= width:
            stride = width // size
            caches[size] = PrefixCache(width, warm.root, tuple(warm.subroot(i, stride) for i in range(0, width, stride)))
    costs = {size: {"siblings": 0, "branch_hashes": 0} for size in caches}
    original, bridges, distinct, pins, openings = 0, 0, set(), [cut.index.encode()], []
    epochs = 0
    for step in range(0, len(updates), batch):
        old = cut
        fields = append(min(old.size + batch, len(rows)))
        ids = [i for i, _ in fields[4]]
        assert len(ids) == cut.size - old.size and all(2 <= i < width for i in ids)
        leaves = {i: profile.row_leaf(body) for i, body in fields[4]}
        current = archive.rows.at(old.row_count)
        bridge = consistency_path(current, width)
        bridges += len(bridge)
        original += len(fields[5])
        for size, cache in caches.items():
            proof = cache.open(warm, ids)
            hashes = cache.check(old.row_count, old.row_root, bridge, leaves, proof)
            costs[size]["siblings"] += len(proof)
            costs[size]["branch_hashes"] += hashes
            if size == 1:
                assert list(proof) == fields[5][:len(proof)]
                assert len(fields[5]) == len(proof) + int(old.row_count > width)
                distinct.update(proof)
        pins.append(cut.index.encode())
        openings.append(archive.index.opening_many(cut.index, [0, 1, cut.used - 1]))
        epochs += 1
    by_key = keys[0]
    packet = archive.query(cut, by_key, 0, cut.size, False)
    result = log.query(profile, cut, by_key, 0, cut.size, False, packet)
    assert len(result) == 2
    return (dict(warm_size=width, keys=len(keys), epochs=epochs, batch=batch, final_rows=cut.row_count,
                 native_row_proof_siblings=original, extra_consistency_nodes=bridges,
                 distinct_warm_siblings=len(distinct), cached=costs),
            (pins, openings), (cut.raw, cut.row_root, result))


def check():
    exact = exact_counts()
    controls = check_binding()
    first, versions, wide = actual_transitions(256, 4, b"first stream")
    second, same_versions, different_wide = actual_transitions(256, 4, b"second stream")
    assert first == second and versions == same_versions and all(a != b for a, b in zip(wide, different_wide, strict=True))
    return dict(exhaustive=exact, rejected_cache_changes=controls, replacements=first, equal_version_roots=len(versions[0]),
                equal_joint_version_openings=len(versions[1]), distinct_full_source_and_rows=True)


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
