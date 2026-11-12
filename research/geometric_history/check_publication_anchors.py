"""Exact publication-anchor diagnostics, not a production log or benchmark.

Run: python3 -m research.geometric_history.check_publication_anchors

Checks sparse publication retention, SHA-256 authenticated occurrence boundaries,
and deferred reference counting against independent finite oracles. Snapshots are
rebuilt from the input in the boundary check; that builder is NOT the proposed
logarithmic updater. Checkpoint signatures, source consistency proofs, the raw
mapper and durable/concurrent execution are not implemented here.
"""

from bisect import bisect_left
from collections import Counter, deque
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import product
import json


def digest(context, tag, *fields):
    """Unambiguous finite-fixture encoding, not a production wire format."""
    return sha256(json.dumps([context, tag, fields], separators=(",", ":"),
                             ensure_ascii=True).encode()).hexdigest()


@dataclass(frozen=True)
class Occurrence:
    position: int
    key: int
    raw: int
    value: int

    def fields(self):
        return self.position, self.key, self.raw, self.value


@dataclass(frozen=True)
class Sequence:
    count: int
    root: str
    leaf: Occurrence | None = None
    left: "Sequence | None" = None
    right: "Sequence | None" = None


def split(count):
    if count < 2:
        raise ValueError("no split for a singleton")
    return 1 << ((count - 1).bit_length() - 1)


def build_sequence(context, rows):
    if not rows:
        raise ValueError("empty occurrence sequence")
    if len(rows) == 1:
        row = rows[0]
        return Sequence(1, digest(context, "occurrence", *row.fields()), row)
    cut = split(len(rows))
    left = build_sequence(context, rows[:cut])
    right = build_sequence(context, rows[cut:])
    return Sequence(len(rows), digest(context, "sequence", len(rows),
                                     left.root, right.root), None, left, right)


@dataclass(frozen=True)
class Opening:
    rank: int
    row: Occurrence
    siblings: tuple[str, ...]


def open_sequence(tree, rank):
    if not 0 <= rank < tree.count:
        raise ValueError("invalid rank")
    position, siblings, node = rank, [], tree
    while node.count > 1:
        if position < node.left.count:
            siblings.append(node.right.root)
            node = node.left
        else:
            siblings.append(node.left.root)
            position -= node.left.count
            node = node.right
    return Opening(rank, node.leaf, tuple(siblings))


def verify_opening(context, root, count, opening):
    if count < 1 or not 0 <= opening.rank < count:
        raise ValueError("invalid authenticated rank")
    if any(type(x) is not int or x < 0 for x in opening.row.fields()):
        raise ValueError("invalid occurrence field")

    def recover(size, rank, depth):
        if size == 1:
            if depth != len(opening.siblings):
                raise ValueError("extra occurrence siblings")
            return digest(context, "occurrence", *opening.row.fields())
        if depth == len(opening.siblings):
            raise ValueError("missing occurrence sibling")
        cut, sibling = split(size), opening.siblings[depth]
        if rank < cut:
            left, right = recover(cut, rank, depth + 1), sibling
        else:
            left, right = sibling, recover(size - cut, rank - cut, depth + 1)
        return digest(context, "sequence", size, left, right)

    if recover(count, opening.rank, 0) != root:
        raise ValueError("occurrence root mismatch")
    return opening.row


@dataclass(frozen=True)
class MapStep:
    key: int
    count: int
    sequence_root: str
    left: str
    right: str

    def root(self, context):
        return digest(context, "dictionary", self.key, self.count,
                      self.sequence_root, self.left, self.right)


@dataclass(frozen=True)
class MapNode:
    step: MapStep
    sequence: Sequence
    left: "MapNode | None"
    right: "MapNode | None"


def map_root(context, node):
    return node.step.root(context) if node else digest(context, "empty-map")


def build_snapshot(context, rows):
    by_key = {}
    for row in rows:
        by_key.setdefault(row.key, []).append(row)
    keys = sorted(by_key)

    def build(ordered):
        if not ordered:
            return None
        middle = len(ordered) // 2
        key = ordered[middle]
        left, right = build(ordered[:middle]), build(ordered[middle + 1:])
        sequence = build_sequence(context, by_key[key])
        step = MapStep(key, sequence.count, sequence.root,
                       map_root(context, left), map_root(context, right))
        return MapNode(step, sequence, left, right)

    return build(keys)


def map_open(node, key):
    path = []
    while node:
        path.append(node.step)
        if key == node.step.key:
            return tuple(path), node.sequence
        node = node.left if key < node.step.key else node.right
    return tuple(path), None


def verify_map(context, root, key, path):
    expected = root
    empty = digest(context, "empty-map")
    for index, step in enumerate(path):
        if expected == empty or step.count < 1 or step.key < 0:
            raise ValueError("invalid map step")
        if step.root(context) != expected:
            raise ValueError("map root mismatch")
        if step.key == key:
            if index + 1 != len(path):
                raise ValueError("extra map steps")
            return step.sequence_root, step.count
        expected = step.left if key < step.key else step.right
    if expected != empty:
        raise ValueError("truncated map path")
    return None


@dataclass(frozen=True)
class Boundary:
    path: tuple[MapStep, ...]
    before: Opening | None
    after: Opening | None


def prove_boundary(tree, key, cut):
    path, sequence = map_open(tree, key)
    if sequence is None:
        return Boundary(path, None, None)
    # Rebuilt finite reference data; not a logarithmic production locator.
    positions = [open_sequence(sequence, i).row.position
                 for i in range(sequence.count)]
    rank = bisect_left(positions, cut)
    before = open_sequence(sequence, rank - 1) if rank else None
    after = open_sequence(sequence, rank) if rank < sequence.count else None
    return Boundary(path, before, after)


def verify_boundary(context, root, anchor, key, cut, proof):
    """Only the certified-index boundary lemma, not checkpoint verification."""
    if not 0 <= cut <= anchor:
        raise ValueError("invalid historical cut")
    header = verify_map(context, root, key, proof.path)
    if header is None:
        if proof.before is not None or proof.after is not None:
            raise ValueError("occurrences for an absent map key")
        return None
    seq_root, count = header

    def checked(opening):
        row = verify_opening(context, seq_root, count, opening)
        if row.key != key or not 0 <= row.position < anchor:
            raise ValueError("occurrence not in this certified index")
        return row

    if proof.before is None:
        if proof.after is None or proof.after.rank != 0:
            raise ValueError("absence requires the first occurrence")
        if checked(proof.after).position < cut:
            raise ValueError("occurrence predates requested cut")
        return None
    before = checked(proof.before)
    if before.position >= cut:
        raise ValueError("claimed latest is too new")
    if proof.after is None:
        if proof.before.rank != count - 1:
            raise ValueError("missing adjacent occurrence")
    else:
        if proof.after.rank != proof.before.rank + 1:
            raise ValueError("nonadjacent occurrence ranks")
        if checked(proof.after).position < cut:
            raise ValueError("a newer old occurrence exists")
    return before.position


class PublicationAnchors:
    def __init__(self):
        self.anchors = {}

    def publish(self, cut, accepted=True):
        if cut < 0:
            raise ValueError("negative cut")
        if accepted and cut:
            block = cut.bit_length() - 1
            previous = self.anchors.get(block, 0)
            if cut < previous:
                raise ValueError("out-of-order installation")
            self.anchors[block] = cut

    def select(self, cut):
        if cut == 0:
            return 0
        anchor = self.anchors[cut.bit_length() - 1]
        if not cut <= anchor < 2 * cut:
            raise ValueError("requested cut was not retained in this block")
        return anchor


def check_publications():
    schedules = queries = operations = 0
    for size in range(13):
        for mask in range(1 << size):
            state, accepted = PublicationAnchors(), [0]
            for cut in range(1, size + 1):
                old = dict(state.anchors)
                state.publish(cut, accepted=False)
                assert state.anchors == old
                operations += 1
                if mask & (1 << (cut - 1)):
                    state.publish(cut)
                    accepted.append(cut)
                    old = dict(state.anchors)
                    state.publish(cut)  # Canonical repeat, including after failure.
                    assert state.anchors == old
                    operations += 2
                for target in accepted:
                    actual = state.select(target)
                    candidates = [s for s in accepted
                                  if target and target <= s < 2 ** target.bit_length()]
                    assert actual == (max(candidates) if target else 0)
                    assert target == 0 or target <= actual < 2 * target
                    queries += 1
                assert sum(state.anchors.values()) < 4 * cut
                assert len(state.anchors) <= cut.bit_length()
            schedules += 1
    # Large fanout can jump over all interior row-cut blocks. No such cut is
    # invented as a publication, and an unpublished/poisoned tail changes none.
    boundaries = (0, 1, 7, 1031, 2048, 4095)
    sparse_queries = 0
    for flags in product((False, True), repeat=len(boundaries)):
        state, accepted = PublicationAnchors(), []
        for cut, flag in zip(boundaries, flags):
            state.publish(cut, flag)
            if flag:
                accepted.append(cut)
        frozen = dict(state.anchors)
        for target in accepted:
            anchor = state.select(target)
            assert anchor in accepted
            assert target == 0 or target <= anchor < 2 * target
            sparse_queries += 1
        assert state.anchors == frozen
    return dict(schedules=schedules, operations=operations, queries=queries,
                skipped_block_schedules=2 ** len(boundaries),
                skipped_block_queries=sparse_queries)


def must_reject(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError("malformed boundary was accepted")


def check_boundaries():
    context, histories, queries, future_absences = "publication-fixture-v1", 0, 0, 0
    for size in range(8):
        for keys in product(range(3), repeat=size):
            rows = [Occurrence(p, key, p // 2, 17 * p + key)
                    for p, key in enumerate(keys)]
            tree = build_snapshot(context, rows)
            root = map_root(context, tree)
            for cut in range(size + 1):
                for key in range(4):
                    proof = prove_boundary(tree, key, cut)
                    answer = verify_boundary(context, root, size, key, cut, proof)
                    expected = next((p for p in range(cut - 1, -1, -1)
                                     if keys[p] == key), None)
                    assert answer == expected
                    queries += 1
                    future_absences += (answer is None and key in keys[cut:])
            histories += 1

    rows = [Occurrence(p, 2 if p % 2 == 0 else 5, p // 2, p)
            for p in range(8)]
    tree = build_snapshot(context, rows)
    root = map_root(context, tree)
    proof = prove_boundary(tree, 2, 3)
    _, sequence = map_open(tree, 2)
    cases = [
        (context, root, 8, 2, 3, replace(proof, after=None)),
        (context, root, 8, 2, 3, replace(proof, after=open_sequence(sequence, 3))),
        (context, root, 8, 2, 3, replace(proof, before=None)),
        (context, root, 8, 2, 3, replace(proof, path=proof.path[:-1])),
        (context, root, 8, 2, 3, replace(proof, path=proof.path + proof.path[-1:])),
        ("other-log", root, 8, 2, 3, proof),
        (context, root, 8, 3, 3, proof),
        (context, root, 8, 2, 9, proof),
        (context, root, 8, 2, 2, proof),
        (context, root, 8, 2, 5, proof),
    ]
    for opening in (
        replace(proof.before, rank=sequence.count),
        replace(proof.before, row=replace(proof.before.row, value=999)),
        replace(proof.before, siblings=proof.before.siblings[:-1]),
        replace(proof.before, siblings=proof.before.siblings + ("00" * 32,)),
    ):
        cases.append((context, root, 8, 2, 3, replace(proof, before=opening)))
    absent = prove_boundary(tree, 3, 3)
    cases.append((context, root, 8, 3, 3, replace(absent, before=proof.before)))
    # A future-index opening is not an opening of the original index root.
    old_root = map_root(context, build_snapshot(context, rows[:3]))
    cases.append((context, old_root, 8, 2, 3, proof))
    for args in cases:
        must_reject(verify_boundary, *args)

    # Demonstrate the missing semantic premise, rather than testing that a hash
    # authenticates completeness. An unchecked root can omit a real occurrence.
    forged_tree = build_snapshot(context, [r for r in rows if r.position != 2])
    forged_root = map_root(context, forged_tree)
    forged = prove_boundary(forged_tree, 2, 3)
    assert verify_boundary(context, forged_root, 8, 2, 3, forged) == 0
    assert forged_root != root  # Exact replay would certify root, not forged_root.
    return dict(histories=histories, boundaries=queries,
                absent_before_first_occurrence=future_absences,
                malformed_rejected=len(cases),
                unaudited_root_counterexamples=1)


class DeferredGraph:
    """Constant-outdegree immutable DAG with explicit external root pins."""

    def __init__(self):
        self.nodes, self.references, self.pins = {}, Counter(), Counter()
        self.queue, self.next_id = deque(), 0
        self.deleted = 0

    def new(self, children=()):
        assert len(children) <= 2 and all(c in self.nodes for c in children)
        node = self.next_id
        self.next_id += 1
        self.nodes[node] = tuple(children)
        self.references[node] = 0
        self.references.update(children)
        return node

    def pin(self, node):
        assert node in self.nodes
        self.pins[node] += 1
        self.references[node] += 1

    def release(self, node):
        assert self.pins[node] > 0
        self.pins[node] -= 1
        if not self.pins[node]:
            del self.pins[node]
        self.queue.append(node)

    def potential(self):
        return 3 * len(self.nodes) + len(self.queue)

    def collect(self, budget):
        used = 0
        while self.queue and used < budget:
            before = self.potential()
            node = self.queue.popleft()
            assert self.references[node] > 0
            self.references[node] -= 1
            if not self.references[node]:
                self.queue.extend(self.nodes.pop(node))
                del self.references[node]
                self.deleted += 1
            assert self.potential() <= before - 1
            used += 1
        return used

    def reachable(self):
        seen, pending = set(), list(self.pins)
        while pending:
            node = pending.pop()
            if node not in seen:
                seen.add(node)
                pending.extend(self.nodes[node])
        return seen

    def audit(self):
        # Reconstruct counts from graph edges, live pins and deferred edge/root
        # removals. This oracle does not run the collector's update procedure.
        expected = Counter({node: 0 for node in self.nodes})
        expected.update(self.pins)
        expected.update(self.queue)
        for children in self.nodes.values():
            expected.update(children)
        assert dict(expected) == dict(self.references)
        assert all(count > 0 for count in expected.values())
        live = self.reachable()
        if not self.queue:
            assert live == set(self.nodes)
        return len(live)


def check_collection():
    fixtures = operations = tasks = allocations = deletions = 0
    largest_stopped_garbage = 0
    for depth in (3, 5, 7):
        width = 1 << depth
        for mode in ("every", "delayed", "sparse"):
            graph = DeferredGraph()

            def full(level):
                if level == 0:
                    return graph.new()
                return graph.new((full(level - 1), full(level - 1)))

            def update(node, level, position):
                if level == 0:
                    return graph.new()
                left, right = graph.nodes[node]
                half = 1 << (level - 1)
                if position < half:
                    left = update(left, level - 1, position)
                else:
                    right = update(right, level - 1, position - half)
                return graph.new((left, right))

            root = full(depth)
            graph.pin(root)
            graph.pin(root)
            anchors = {depth: (width, root)}
            row_count = width  # Prefilled valid fixture: tree size <= 2R.
            high_water = graph.potential()
            graph.audit()

            def finish(old_potential, budget):
                nonlocal operations, tasks, high_water
                tasks += graph.collect(budget)
                live = graph.audit()
                assert live <= 2 * (row_count + sum(s for s, _ in anchors.values()))
                assert graph.potential() <= max(old_potential, 3 * live)
                high_water = max(high_water, 3 * live)
                assert graph.potential() <= high_water <= 30 * row_count
                operations += 1

            for step in range(3 * width):
                before, issued = graph.potential(), graph.next_id
                new_root = update(root, depth, step % width)
                graph.pin(new_root)
                graph.release(root)
                root = new_root
                row_count += 1
                created = graph.next_id - issued
                assert created == depth + 1
                finish(before, 3 * created + 1)

                publish = (mode == "every" or
                           mode == "delayed" and row_count == 2 * width - 1 or
                           mode == "sparse" and row_count % 17 == 0)
                if publish:
                    before = graph.potential()
                    block, releases = row_count.bit_length() - 1, 0
                    graph.pin(root)
                    if block in anchors:
                        graph.release(anchors[block][1])
                        releases = 1
                    anchors[block] = row_count, root
                    finish(before, releases)
                    if mode == "delayed":
                        garbage = len(graph.nodes) - len(graph.reachable())
                        assert garbage >= width // 2
                        largest_stopped_garbage = max(largest_stopped_garbage, garbage)
                        frozen = (graph.potential(), dict(graph.nodes), tuple(graph.queue))
                        # A stopped source need not flush this garbage to serve
                        # either live current or retained historical roots.
                        assert all(r in graph.nodes for _, r in anchors.values())
                        assert frozen == (graph.potential(), dict(graph.nodes), tuple(graph.queue))
                # Canonical repeated publication pins the same node: no graph job.
            fixtures += 1
            allocations += graph.next_id
            deletions += graph.deleted
    return dict(fixtures=fixtures, audited_operations=operations, collector_tasks=tasks,
                allocated_nodes=allocations, reclaimed_nodes=deletions,
                largest_stopped_garbage_nodes=largest_stopped_garbage,
                fixed_outdegree=2, whole_system_or_durability_implementation=False)


def main():
    result = dict(scope="Exact finite diagnostics; no signatures, raw adapter or timing claim",
                  publications=check_publications(),
                  boundaries=check_boundaries(),
                  reclamation=check_collection())
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
