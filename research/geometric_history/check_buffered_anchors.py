"""Independent finite checks for buffered snapshots and bounded retirement.

Run: python3 -m research.geometric_history.check_buffered_anchors
No timings, packed-codec integration, signatures or full raw log are claimed.
"""

from dataclasses import replace
from itertools import product
from types import SimpleNamespace
from collections import Counter
import json
import random

from .buffered_anchors import Controller, Control, Wire, proof, verify


def source_image(rows):
    result = {}
    for row, slot in enumerate(rows):
        result[slot] = row
    return result


def mutable_image(arena, handle):
    if handle is None:
        return {}
    obj = arena.objects[handle]
    node = obj.data
    assert isinstance(node, Control)
    if not node.height:
        return {node.lo: node.last}
    result = {}
    for child in obj.edges[:2]:
        result.update(mutable_image(arena, child))
    for pair in node.rows:
        result[pair.slot] = pair.row
    return result


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("malformed buffered proof accepted")


def stream(kind, length, seed):
    rng = random.Random(seed)
    slots = 0
    for i in range(length):
        if kind == "fresh":
            slot = slots
        elif kind == "hot":
            slot = slots if slots < 19 else (i * 7) % 3
        elif kind == "late":
            slot = slots if i > length // 2 or not slots else i % slots
        elif kind == "mixed":
            slot = slots if not slots or rng.randrange(4) == 0 else rng.randrange(slots)
        else:
            raise ValueError(kind)
        slots += slot == slots
        yield slot


def run_fixture(assignments, budget, schedule, counts, threshold=16):
    ctl = Controller(width=4, budget=budget, threshold=threshold)
    rows = []
    empty = ctl.publish()
    assert verify(empty, 0, proof(ctl.arena, empty, 0)) is None
    counts["canonical_empty"] += 1
    peak_reachable = 0

    def observe_collection():
        nonlocal peak_reachable
        # The theorem is over individual operations. A failed publication can
        # temporarily add a reachable cached root before an accepted one
        # releases its old anchor, so sample both operation boundaries.
        peak_reachable = max(peak_reachable, len(ctl.arena.reachable()))
        assert ctl.arena.potential() <= 6 * peak_reachable
        counts["reclamation_boundaries"] += 1

    for slot in assignments:
        ctl.append(slot)
        observe_collection()
        rows.append(slot)
        expected = source_image(rows)
        assert mutable_image(ctl.arena, ctl.primary.current) == expected
        counts["serving_images"] += 1
        if ctl.builder is not None:
            selected = {key: value for key, value in expected.items()
                        if ctl.marks[key] == ctl.generation}
            assert mutable_image(ctl.arena, ctl.builder.current) == selected
            counts["partial_builder_images"] += 1
        accepted = schedule == "dense" or ctl.cut in (1, 3, 4, 7, 16, 29, 65, 73, 129)
        if ctl.cut % 11 == 0:
            old_anchors = dict(ctl.anchors)
            ctl.publish(accepted=False)
            observe_collection()
            assert ctl.anchors == old_anchors
            counts["failed_installations"] += 1
        if accepted:
            cp = ctl.publish()
            observe_collection()
            before = ctl.accounting()
            assert ctl.publish() == cp and ctl.accounting() == before
            counts["memoized_publications"] += 1
            for key in range(cp.capacity):
                packet = proof(ctl.arena, cp, key)
                assert verify(cp, key, packet) == expected.get(key)
                counts["published_vector_openings"] += 1
    ctl.publish()
    observe_collection()
    final_accounting = ctl.accounting()
    original_cps = dict(ctl.published)
    query_cps = {cut: ctl.select(cut) for cut in original_cps}
    for cut, cp in query_cps.items():
        assert cp.cut == cut if cut < threshold else cut <= cp.cut < 2 * cut

    # Only retained immutable bodies are made available to the query routine.
    # Remove every current control and every unretained/garbage object from
    # this read view, without finishing a collector or rebuilding a snapshot.
    roots = [cp.handle for cp in list(ctl.early.values()) + list(ctl.anchors.values())]
    selected = ctl.arena.reachable(roots)
    archive = SimpleNamespace(objects={h: ctl.arena.objects[h] for h in selected})
    assert all(isinstance(obj.data, Wire) for obj in archive.objects.values())
    counts["stopped_archive_views"] += 1
    counts["objects_hidden_from_reads"] += len(ctl.arena.objects) - len(archive.objects)
    stale = [cp for cut, cp in original_cps.items()
             if cut >= threshold and query_cps[cut].cut != cut]
    counts["replaced_late_publications"] += len(stale)
    counts["reclaimed_late_root_bodies"] += sum(cp.handle not in ctl.arena.objects for cp in stale)

    for cut, cp in query_cps.items():
        expected = source_image(rows[:cp.cut])
        for key in range(cp.capacity):
            packet = proof(archive, cp, key)
            assert verify(cp, key, packet) == expected.get(key)
            counts["stopped_selected_index_openings"] += 1
            if cut < threshold:
                assert cp == original_cps[cut]
                counts["original_early_openings"] += 1
            else:
                counts["bounded_age_anchor_openings"] += 1
            if packet:
                reject(verify, replace(cp, root="0" * 64), key, packet)
                reject(verify, replace(cp, width=cp.width + 1), key, packet)
                reject(verify, replace(cp, cut=0), key, packet)
                bad = replace(packet[0], last=packet[0].last + 1)
                reject(verify, cp, key, (bad,) + packet[1:])
                reject(verify, cp, key, packet + (packet[-1],))
                reject(verify, cp, key, packet[:-1])
                counts["proof_mutations_rejected"] += 6
        # The selected vector is an anchor component. The complete old-count
        # boundary/raw-range relation is checked in check_counted_history.
    assert final_accounting == ctl.accounting()
    counts["queries_without_controller_or_gc_work"] += 1
    counts["actual_graph_deletions"] += ctl.arena.deleted
    counts["out_of_global_order_batches"] += final_accounting["out_of_global_order"]
    counts["profile_switches"] += ctl.switches
    counts["nonempty_gc_boundaries"] += ctl.queue_boundaries
    return final_accounting


def check_calendars(counts):
    # Symbolic large widths require no source allocation. Model the worst
    # possible D_0=S rebuild and both stopped/mid-copy publication cases.
    for initial in (4, 5, 8, 16):
        width = initial
        total_copies = 0
        for _ in range(6):
            start = 1 << (width - 2)
            deadline = 2 * start
            total_copies += start
            assert deadline < 1 << width
            assert total_copies <= 2 * start
            assert (1 << (2 * width - 2)) == 4 * start * start
            for copied in (0, 1, start // 2, start):
                cut = start + copied
                assert cut <= deadline
                assert width <= 2 * (cut.bit_length() + initial)
                counts["symbolic_migration_calendar_points"] += 1
            width *= 2


def main():
    counts, fixtures = Counter(), []
    check_calendars(counts)
    # Exhaust all three-label traces; canonicalize labels on their first use
    # so every new label receives the next stable slot.
    for raw in product(range(3), repeat=5):
        labels, assignments = {}, []
        for item in raw:
            if item not in labels:
                labels[item] = len(labels)
            assignments.append(labels[item])
        run_fixture(assignments, 16, "sparse", counts)
        counts["exhaustive_small_traces"] += 1
    for budget in (16, 64, 256):
        for kind in ("fresh", "hot", "mixed", "late"):
            for schedule in ("sparse", "dense"):
                result = run_fixture(stream(kind, 180, 20261112), budget, schedule, counts)
                fixtures.append(dict(kind=kind, budget=budget, schedule=schedule, **result))
    # Stop while the second migration is incomplete and while its original
    # serving profile is still the authoritative published format.
    for length in (4, 5, 66, 89):
        run_fixture(stream("fresh", length, 1), 64, "dense", counts)
    assert counts["profile_switches"] > 0 and counts["partial_builder_images"] > 0
    assert counts["reclaimed_late_root_bodies"] > 0 and counts["nonempty_gc_boundaries"] > 0
    assert counts["out_of_global_order_batches"] > 0
    print(json.dumps(dict(scope="finite hashed snapshot, cache, retention and migration relations",
                          complete_raw_log=False, packed_codec_integrated=False,
                          real_signatures=False, benchmark=False,
                          counts=dict(sorted(counts.items())), fixtures=fixtures), indent=2))


if __name__ == "__main__":
    main()
