"""Check local update proofs and a source-authenticated key-routing omission.

Run: python3 -m research.geometric_history.check_buffered_transition
This is not a recursive proof system, complete raw adapter or benchmark.
"""

from collections import Counter
from dataclasses import replace
from itertools import product
import json
import random

from .buffered_anchors import proof, verify
from .buffered_transition import Disclosure, Producer, verify_update
from .counted_history import build_tree, open_leaf, verify_leaf


def reject(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError("malformed local transition accepted")


def fixture(assignments, budget, counts):
    producer = Producer(width=10, budget=budget)
    expected = {}
    for slot in assignments:
        old, new, packet = producer.step(slot)
        work = verify_update(old, slot, new, packet)
        expected[slot] = new.cut - 1
        assert work.positions == 1 + work.forwards
        assert work.old_bodies <= work.positions and work.rebuilt_bodies == work.positions
        assert work.scalar_visit_allowance <= 96 * old.batch * work.positions
        assert work.helper_indices <= 2 * old.batch * work.positions
        counts["accepted_updates"] += 1
        counts["disclosed_positions"] += work.positions
        counts["forwarded_children"] += work.forwards
        counts["virtual_capacity_wrappers"] += work.virtual_parents
        for key in range(new.capacity):
            assert verify(new, key, proof(producer.arena, new, key)) == expected.get(key)
            counts["independent_vector_checks"] += 1
        reject(verify_update, replace(old, root="0" * 64), slot, new, packet)
        reject(verify_update, old, slot, replace(new, root="0" * 64), packet)
        reject(verify_update, old, slot, replace(new, cut=new.cut + 1), packet)
        reject(verify_update, old, slot, replace(new, width=new.width + 1), packet)
        reject(verify_update, old, slot, new, packet + (Disclosure(None),))
        reject(verify_update, old, slot, new, packet[:-1])
        counts["root_count_profile_framing_rejections"] += 6
        for i, disclosure in enumerate(packet):
            body = disclosure.body
            if body is not None:
                changed = replace(disclosure, body=replace(body, last=body.last + 1))
                reject(verify_update, old, slot, new, packet[:i] + (changed,) + packet[i + 1:])
                reject(verify_update, old, slot, new, packet[:i] + (Disclosure(None),) + packet[i + 1:])
                counts["old_body_mutations_rejected"] += 2
            order = disclosure.slot_order
            variants = [order + (0,)]
            if order:
                variants.extend([order[:-1], (len(order),) + order[1:], (-1,) + order[1:]])
            if len(order) > 1:
                variants.extend([(order[0], order[0]) + order[2:], tuple(reversed(order))])
            for changed_order in variants:
                changed = replace(disclosure, slot_order=changed_order)
                reject(verify_update, old, slot, new, packet[:i] + (changed,) + packet[i + 1:])
                counts["malformed_permutation_helpers_rejected"] += 1
        counts["linear_scalar_allowance_checks"] += 1
    assert producer.total_positions == producer.cut + producer.net.flushes
    assert producer.net.moves <= producer.net.available_depth
    counts["path_sum_identities"] += 1


def required_slots(raws):
    """Independent exact mapper/allocator for the one-label byte fixture."""
    assigned, slots = {}, []
    for raw in raws:
        slots.append(0)  # Every source record has a marker.
        key = raw.partition(b"|")[0]
        if key:
            if key not in assigned:
                assigned[key] = len(assigned) + 1
            slots.append(assigned[key])
    return slots


def check_semantic_counterexample(counts):
    context = "source-bound-slot-alias/v1"
    raw = [b"a|first", b"a|second"]
    canonical, malicious = required_slots(raw), [0, 1, 0, 2]
    assert canonical == [0, 1, 0, 1] and malicious != canonical
    raw_tree = build_tree(context, "raw", [x.hex() for x in raw])
    # Descriptor fields: row, marker/application tag, key, slot, raw ordinal,
    # per-slot count. The weak relation checks this count, not per-key uniqueness.
    descriptors = [(0, "marker", "", 0, 0, 1),
                   (1, "application", "a", 1, 0, 1),
                   (2, "marker", "", 0, 1, 2),
                   (3, "application", "a", 2, 1, 1)]
    row_tree = build_tree(context, "rows", descriptors)
    producer = Producer()
    for slot in malicious:
        old, new, packet = producer.step(slot)
        verify_update(old, slot, new, packet)
        counts["malicious_semantically_incomplete_but_valid_updates"] += 1
    # Both application rows and their original bytes really belong to the
    # source. No Merkle hash or local transition proof is forged.
    for at in (1, 3):
        row = verify_leaf(context, "rows", row_tree.root, row_tree.count,
                          open_leaf(row_tree, at))
        source = verify_leaf(context, "raw", raw_tree.root, raw_tree.count,
                             open_leaf(raw_tree, row[4]))
        assert bytes.fromhex(source).partition(b"|")[0].decode() == row[2]
        counts["genuine_source_and_row_openings"] += 2
    cp = producer.checkpoint
    selected = verify(cp, 1, proof(producer.arena, cp, 1))
    assert selected == 1
    row = verify_leaf(context, "rows", row_tree.root, row_tree.count,
                      open_leaf(row_tree, selected))
    selected_raw = bytes.fromhex(verify_leaf(context, "raw", raw_tree.root,
                                             raw_tree.count, open_leaf(raw_tree, row[4])))
    direct_latest = next(x for x in reversed(raw) if x.partition(b"|")[0] == b"a")
    assert selected_raw == b"a|first" and direct_latest == b"a|second"
    counts["stale_latest_accepted_by_weak_composition"] += 1

    def check_key_allocation(raws, supplied):
        if required_slots(raws) != supplied:
            raise ValueError("source key assigned to a noncanonical slot")

    reject(check_key_allocation, raw, malicious)
    check_key_allocation(raw, canonical)
    counts["full_source_allocator_rejections"] += 1
    return dict(raw=[x.hex() for x in raw], canonical_slots=canonical,
                malicious_slots=malicious, raw_root=raw_tree.root,
                row_root=row_tree.root, index_root=cp.root,
                weak_answer=selected_raw.decode(), actual_answer=direct_latest.decode())


def main():
    counts = Counter()
    for sequence in product(range(3), repeat=5):
        labels, assignments = {}, []
        for value in sequence:
            labels.setdefault(value, len(labels))
            assignments.append(labels[value])
        fixture(assignments, 40, counts)
        counts["exhaustive_short_traces"] += 1
    for budget in (40, 160, 640):
        for kind in ("fresh", "repeat", "mixed"):
            rng, allocated, assignments = random.Random(20261112), 0, []
            for i in range(160):
                if not allocated or kind == "fresh" or (kind == "mixed" and rng.randrange(3) == 0):
                    slot = allocated; allocated += 1
                else:
                    slot = rng.randrange(allocated)
                assignments.append(slot)
            fixture(assignments, budget, counts)
    counterexample = check_semantic_counterexample(counts)
    assert counts["forwarded_children"] > 0 and counts["virtual_capacity_wrappers"] > 0
    print(json.dumps(dict(scope="local net assignment relation and missing key-routing obligation",
                          complete_semantic_certificate=False, recursive_backend=False,
                          benchmark=False, counts=dict(sorted(counts.items())),
                          counterexample=counterexample), indent=2))


if __name__ == "__main__":
    main()
