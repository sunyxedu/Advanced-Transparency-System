"""Move issued states between hash and fixed CRT layouts and compare independent source executions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import checkpoint_manifest as manifest
from check_historical_point_vector import reject
from check_static_rsa_vector import read
from crt_epoch_registry import PublicSchedule, Registry
from crt_fixed_basis import Table
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from rank_page_cover import Directory
from row_state_rebuild import rebuild, transfer
import single_row_history as log
from versioned_slot_log import SourceFrame


def check(group):
    raw_policy = sha256(b'portable policy').digest()
    initial = sha256(b'portable boot').digest()
    source_id = sha256(b'portable image').digest()
    labels = [[b'one'], [], [b'two', b'one'], [b'three'], [b'one'], [b'one', b'one'], [], [b'four'], [b'three']]
    raw = [caps.encode([i, ids]) for i, ids in enumerate(labels)]
    tree = Directory(TreeHash, True)
    for value in raw:
        tree.append_leaf(TreeHash.leaf(value))
    table = Table(Registry(PublicSchedule(group, 4, 64)))
    profiles = [log.Profile(b'portable', raw_policy, initial, source_id, limit, b, depth, cg,
                            crt_registry=pp, portable_rows=True)
                for limit, b, depth, cg, pp in ((16, 4, 2, None, None), (100, 2, 5, None, None), (128, 4, 2, group, table))]
    archives = [log.Archive(p, tree, raw) for p in profiles]
    cuts = (1, 3, 4, 7, 9)
    previous, start = initial, 0
    comparisons = 0
    for stop in cuts:
        src, _ = manifest.make(raw_policy, start, raw[start:stop], labels[start:stop], tree_catalogue=True)
        next_state = sha256(bytes([stop])).digest()
        frame = SourceFrame(previous, next_state, src.statement())
        original = [a.append(frame, labels[start:stop], joint=True).state for a in archives]
        material = [(row.wire(), death) for row, death in zip(archives[0].rows, archives[0].deaths, strict=True)]
        assert all(a.rows == archives[0].rows and a.deaths == archives[0].deaths for a in archives)
        for i, (p, state) in enumerate(zip(profiles, original, strict=True)):
            assert rebuild(p, material, state.size, state.produced, state.consumed) == state.pin
            for j, q in enumerate(profiles):
                assert transfer(p, q, original[i], material) == original[j]
                comparisons += 1
        previous, start = next_state, stop
    a, target = archives[0], profiles[1]
    expired = next(i for i, x in enumerate(a.deaths) if x is not None)
    malformed = list(material)
    malformed[expired] = (malformed[expired][0], None)
    reject(lambda: transfer(profiles[0], target, original[0], malformed))
    reject(lambda: transfer(profiles[0], target, original[0], material[:-1]))
    wrong = log.Profile(b'different-origin', raw_policy, initial, source_id, 100, 2, 5, portable_rows=True)
    reject(lambda: transfer(profiles[0], wrong, original[0], material))
    return dict(issued_states=len(cuts), verified_layout_pairs=comparisons, retained_rows=len(material),
                independent_raw_roots=[state.raw.hex() for state in original])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(read(args.parameters))))
