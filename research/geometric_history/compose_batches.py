"""Compose COMPLETE adjacent batch witnesses without an old-state snapshot.

This is witness transport, not aggregation of succinct proofs. Child raw
bytes, old openings and local update witnesses remain required and charged.
"""

from bisect import bisect_left
from dataclasses import dataclass

from .batch_openings import Atom, Opaque, net_read
from .buffered_anchors import empty
from .buffered_transition import Disclosure
from .counted_history import branch_hash, leaf_hash, require, split
from .semantic_batches import Batch, Checkpoint, projected, verify_batch


@dataclass(frozen=True)
class Transition:
    old: Checkpoint
    new: Checkpoint
    records: tuple
    packet: Batch


class RowCatalogue:
    def __init__(self, context):
        self.context, self.nodes = context, {}

    def install(self, size, root, value):
        key = size, root
        require(key not in self.nodes or self.nodes[key] == value, 'conflicting row catalogue')
        self.nodes[key] = value

    def read_proof(self, root, count, indices, proof):
        cursor = 0

        def walk(size, start, low, high):
            nonlocal cursor
            if low == high or size == 1:
                require(cursor < len(proof), 'catalogue proof truncated')
                item = proof[cursor]
                cursor += 1
                if low == high:
                    require(type(item) is Opaque, 'catalogue opaque')
                    return item.root
                require(type(item) is Atom and indices[low] == start and high == low + 1,
                        'catalogue leaf')
                digest = leaf_hash(self.context, 'row', item.value)
                self.install(1, digest, item)
                return digest
            at = split(size)
            pivot = bisect_left(indices, start + at, low, high)
            left = walk(at, start, low, pivot)
            right = walk(size - at, start + at, pivot, high)
            digest = branch_hash(self.context, 'row', size, left, right)
            self.install(size, digest, (left, right))
            return digest

        if indices:
            require(walk(count, 0, 0, len(indices)) == root, 'catalogue row root')
        require(cursor == len(proof), 'catalogue extra rows')

    def old_frontier(self, count, root, frontier):
        sizes = [1 << i for i in reversed(range(count.bit_length())) if count >> i & 1]
        require(len(sizes) == len(frontier) and count > 0, 'catalogue frontier')
        size, out = sizes[-1], frontier[-1]
        for left_size, left in reversed(list(zip(sizes, frontier))[:-1]):
            size += left_size
            digest = branch_hash(self.context, 'row', size, left, out)
            self.install(size, digest, (left, out))
            out = digest
        require(size == count and out == root, 'catalogue frontier root')

    def opening(self, count, root, indices):
        out = []

        def walk(size, digest, start, low, high):
            if low == high:
                out.append(Opaque(digest))
                return
            require((size, digest) in self.nodes, 'missing old row catalogue node')
            item = self.nodes[size, digest]
            if size == 1:
                require(type(item) is Atom and indices[low] == start and high == low + 1,
                        'catalogue output leaf')
                out.append(item)
                return
            left, right = item
            at = split(size)
            pivot = bisect_left(indices, start + at, low, high)
            walk(at, left, start, low, pivot)
            walk(size - at, right, start + at, pivot, high)

        if indices:
            walk(count, root, 0, 0, len(indices))
        return tuple(out)


def net_open_catalogue(checkpoint, slots, catalogue):
    out = []

    def walk(root, lo, height, queries):
        if root == empty(checkpoint.width, checkpoint.batch, lo, height):
            out.append(Disclosure(None))
            return
        require(root in catalogue, 'missing old net catalogue body')
        item = catalogue[root]
        body = item.body
        require((body.lo, body.height, body.width, body.batch) ==
                (lo, height, checkpoint.width, checkpoint.batch), 'catalogue net shape')
        out.append(item)
        if not height:
            return
        pending = {slot for slot, row in body.pairs}
        middle = lo + (1 << (height - 1))
        rest = [slot for slot in queries if slot not in pending]
        for side in (0, 1):
            selected = [slot for slot in rest if int(slot >= middle) == side]
            if selected:
                walk(body.children[side], middle if side else lo, height - 1, selected)

    if slots:
        walk(checkpoint.root, 0, checkpoint.capacity.bit_length() - 1, slots)
    return tuple(out)


def compose(left, right):
    require(type(left) is Transition and type(right) is Transition, 'transition shape')
    require(left.new == right.old, 'nonadjacent public checkpoints')
    left_rows, left_work = verify_batch(left.old, left.new, left.records, left.packet)
    _, right_work = verify_batch(right.old, right.new, right.records, right.packet)
    if not left.records or not right.records:
        packet = right.packet if not left.records else left.packet
        return Transition(left.old, right.new, left.records + right.records, packet), dict(
            empty_side=True, child_updates=left_work['updates'] + right_work['updates'])
    left_keys = sorted({key for group in projected(left.records) for key in group})
    right_keys = sorted({key for group in projected(right.records) for key in group})
    left_hints, right_hints = dict(zip(left_keys, left.packet.hints)), dict(zip(right_keys, right.packet.hints))
    new_keys = {row.slot: row.key for row in left_rows if row.slot >= left.old.net.slots}
    keys = sorted(set(left_keys) | set(right_keys))
    hints, remapped = [], 0
    for key in keys:
        if key in left_hints:
            slot = left_hints[key]
        else:
            slot = right_hints[key]
            if slot >= left.old.net.slots:
                require(slot in new_keys and new_keys[slot] in left_hints, 'new-slot ancestry')
                slot = left_hints[new_keys[slot]]
                remapped += 1
        hints.append(slot)
    slots = tuple(sorted(set(hints)))

    net_catalogue, origins = {}, {}

    def add(proof, kind):
        for item in proof:
            if item.body is not None:
                root = item.body.root()
                require(root not in net_catalogue or net_catalogue[root] == item,
                        'conflicting net catalogue')
                net_catalogue[root] = item
                origins.setdefault(root, set()).add(kind)

    add(left.packet.old_net, 'left-read')
    for update in left.packet.updates:
        add(update.proof, 'left-update')
    add(right.packet.old_net, 'right-read')
    old_net = net_open_catalogue(left.old.net, slots, net_catalogue)
    positions, _ = net_read(left.old.net, slots, old_net)
    require(all(type(p) is int for p in positions), 'rewound missing slot')
    indices = tuple(sorted(set(positions)))
    rows = RowCatalogue(left.old.context)
    for child in (left, right):
        queries = tuple(sorted(set(child.packet.hints)))
        values, _ = net_read(child.old.net, queries, child.packet.old_net)
        rows.read_proof(child.old.row_root, child.old.net.cut,
                        tuple(sorted(set(values))), child.packet.old_rows)
    rows.old_frontier(left.old.net.cut, left.old.row_root, left.packet.row_frontier)
    old_rows = rows.opening(left.old.net.cut, left.old.row_root, indices)
    packet = Batch(tuple(hints), old_net, old_rows, left.packet.raw_frontier,
                   left.packet.row_frontier, left.packet.updates + right.packet.updates)
    combined = Transition(left.old, right.new, left.records + right.records, packet)
    stats = dict(empty_side=False, combined_old_slots=len(slots), remapped_new_predecessors=remapped,
                 net_catalogue_bodies=len(net_catalogue), row_catalogue_nodes=len(rows.nodes),
                 net_output_bodies=len(old_net), row_output_items=len(old_rows),
                 update_only_rewind_bodies=sum(
                     item.body is not None and origins[item.body.root()] == {'left-update'}
                     for item in old_net),
                 child_updates=left_work['updates'] + right_work['updates'])
    return combined, stats
