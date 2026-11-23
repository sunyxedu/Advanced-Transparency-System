"""Audit online partition refinement on equal-frequency, previously unknown cochanging key sets."""

from collections import Counter
from hashlib import sha256
import json
from math import log2
from types import SimpleNamespace

from check_cochange_source import AREA, flat_update, live
from cochange_merkle_map import EMPTY, Session
import cochange_archive_storage as storage
from cochange_posting_index import refine
from ownerless_cochange import Locator


def reverse(i, groups):
    return int(f"{i:0{groups.bit_length() - 1}b}"[::-1], 2)


def cycle(groups, size, rounds):
    total = groups * size
    co_nodes, flat_nodes, prior_nodes = {}, {}, {}
    few_nodes, birth_states = {}, []
    birth = few_top = EMPTY
    hints = Locator({}, 0)
    owners = top = original = oracle = EMPTY
    mapping, values = {}, {}
    co_states, flat_states, oracle_states = [], [], []
    epochs = []
    entropy = 0
    for e in range(1 + rounds * groups):
        picked = (range(total) if not e else range(reverse((e - 1) % groups, groups), total, groups))
        updates = []
        for k in picked:
            v = sha256(k.to_bytes(8, "big") + e.to_bytes(8, "big")).digest()
            updates.append((k, values.get(k), v))
            values[k] = v
        assigned = [mapping.get(k) for k, _, _ in updates]
        lookup_cost = Counter(mapping.values())
        changes = Counter(i for i in assigned if i is not None)
        for g, d in changes.items():
            pop = lookup_cost[g]
            if d < pop:
                entropy += d * log2(pop / d) + (pop - d) * log2(pop / (pop - d))
        writer = Session(store=co_nodes)
        on, gn, moves, stats = refine(writer, owners, top, updates, assigned)
        checker = Session(proof=writer.emitted)
        assert refine(checker, owners, top, updates, assigned)[:2] == (on, gn)
        checker.finish()
        alternative = Session(store=few_nodes)
        birth, few_top, changes, _ = refine(alternative, birth, few_top, updates, assigned, migrate_owners=False)
        assert few_top == gn and changes == moves
        hints.update(e + 1, changes)
        birth_states.append(SimpleNamespace(births=birth, groups=few_top))
        owners, top = on, gn
        mapping.update((k, int.from_bytes(v, "big")) for k, _, v in moves)
        original, flat = flat_update(flat_nodes, original, updates)
        ordered = [((k % groups) * size + k // groups, old, v) for k, old, v in updates]
        oracle, best = flat_update(prior_nodes, oracle, ordered)
        epochs.append(dict(cochange=writer.creations, ownerless=alternative.creations,
                           ownerless_open=len(alternative.emitted), flat=flat.creations, oracle=best.creations,
                           cochange_open=len(writer.emitted), flat_open=len(flat.emitted), oracle_open=len(best.emitted),
                           moved=stats["moved"], splits=stats["splits"]))
        co_states.append(SimpleNamespace(owners=on, groups=gn))
        flat_states.append(original); oracle_states.append(oracle)
    assert top.count == groups and abs(entropy - total * log2(groups)) < 1e-7
    warm = epochs[groups + 1:]
    return dict(keys=total, groups=groups, keys_per_group=size, releases=len(epochs), learned_entropy=entropy,
                all_releases={k: sum(v[k] for v in epochs) for k in epochs[0]},
                after_first_complete_cycle={k: sum(v[k] for v in warm) / len(warm) for k in epochs[0]},
                retained_native_nodes=dict(cochange=live(co_states, co_nodes, groups=True), fixed=live(flat_states, flat_nodes),
                                           ownerless=live(birth_states, few_nodes, groups=True),
                                           future_permutation=live(oracle_states, prior_nodes)),
                packed_directory_bytes=dict(cochange=storage.directory(co_states, co_nodes, grouped=True)["bytes"],
                    ownerless=storage.directory(birth_states, few_nodes, grouped=True)["bytes"],
                    fixed=storage.directory(flat_states, flat_nodes, grouped=False)["bytes"],
                    future_permutation=storage.directory(oracle_states, prior_nodes, grouped=False)["bytes"]),
                ownerless_locator=storage.locator(hints, len(epochs)),
                oracle_extra_stable_dictionary=total)


def dispersion():
    result = 0
    for g in (2, 4, 8, 16, 32, 64):
        release = [reverse(i, g) for i in range(g)] * 2
        for a in range(g):
            for w in range(1, g + 1):
                hits = [i for i, k in enumerate(release) if (k-a) % g < w]
                assert max(y - x for x, y in zip(hits, hits[1:])) * w <= 4 * g
                result += 1
    return result


if __name__ == "__main__":
    AREA.mkdir(parents=True, exist_ok=True)
    result = dict(dispersion_intervals=dispersion(), traces=[cycle(g, 32, 4) for g in (8, 32, 128)]
                  + [cycle(128, 32, 8)])
    (AREA / "layout.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
