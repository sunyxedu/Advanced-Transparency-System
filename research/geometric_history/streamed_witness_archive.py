"""Resettable complete witnesses generated directly from a shared archive.

Each prepare call pays for metadata and a first old-net traversal. The
returned streams pay for the second traversal and their actual emissions.
The retained archive is additional storage, not part of the workspace saving.
"""

from bisect import bisect_left
from dataclasses import dataclass

from .batch_openings import Atom, Opaque, ordered_indices
from .buffered_anchors import Wire, empty
from .buffered_transition import Disclosure
from .counted_history import branch_hash, require, split
from .streamed_openings import net_read
from .streamed_routing import configure
from .streamed_semantic_rows import Packet


def charge(work, key, amount=1):
    work[key] = work.get(key, 0) + amount


def net_open(checkpoint, slots, catalogue, work):
    """Same canonical proof order; no output tape or per-depth query copies."""
    ordered_indices(slots, checkpoint.slots)
    charge(work, 'net_generation_passes')
    resolved = [False] * len(slots)

    def walk(root, lo, height, low, high):
        charge(work, 'net_query_visits', high - low)
        charge(work, 'net_disclosures')
        if root == empty(checkpoint.width, checkpoint.batch, lo, height):
            yield Disclosure(None)
            return
        require(root in catalogue, 'missing archived net body')
        item = catalogue[root]
        require(type(item) is Disclosure and type(item.body) is Wire, 'archived net encoding')
        body = item.body
        require((body.width, body.batch, body.lo, body.height) ==
                (checkpoint.width, checkpoint.batch, lo, height), 'archived net coordinates')
        charge(work, 'net_body_hashes')
        require(body.root() == root, 'archived net digest')
        yield item
        if not height:
            return
        ordered = tuple(body.pairs[index] for index in item.slot_order)
        charge(work, 'net_pairs', len(ordered))
        middle, cursor = lo + (1 << (height - 1)), 0
        pivot = bisect_left(slots, middle, low, high)
        left_active = right_active = False
        for index in range(low, high):
            if resolved[index]:
                continue
            slot = slots[index]
            while cursor < len(ordered) and ordered[cursor][0] < slot:
                cursor += 1
            if cursor < len(ordered) and ordered[cursor][0] == slot:
                resolved[index] = True
            elif slot < middle:
                left_active = True
            else:
                right_active = True
        left, right = body.children
        del item, body, ordered
        if left_active:
            yield from walk(left, lo, height - 1, low, pivot)
        if right_active:
            yield from walk(right, middle, height - 1, pivot, high)

    if slots:
        yield from walk(checkpoint.root, 0, checkpoint.capacity.bit_length() - 1, 0, len(slots))


def chronicle_open(tree, count, indices, work):
    require(type(count) is int and 0 <= count <= len(tree.values), 'chronicle count')
    ordered_indices(indices, count)

    def fringe(start, size):
        if size & (size - 1) == 0:
            require(start % size == 0, 'unaligned complete subtree')
            charge(work, 'chronicle_subtree_reads')
            return tree.levels[size.bit_length() - 1][start // size]
        at = split(size)
        left, right = fringe(start, at), fringe(start + at, size - at)
        charge(work, 'chronicle_fringe_hashes')
        return branch_hash(tree.context, tree.domain, size, left, right)

    def walk(start, size, low, high):
        if low == high:
            charge(work, 'chronicle_opaques')
            yield Opaque(fringe(start, size))
        elif size == 1:
            require(high == low + 1 and indices[low] == start, 'chronicle leaf')
            charge(work, 'chronicle_atoms')
            yield Atom(tree.values[start])
        else:
            at = split(size)
            pivot = bisect_left(indices, start + at, low, high)
            yield from walk(start, at, low, pivot)
            yield from walk(start + at, size - at, pivot, high)

    if indices:
        yield from walk(0, count, 0, len(indices))


@dataclass(frozen=True)
class Sources:
    old: object
    new: object
    records: object
    packet: Packet
    work: dict


def prepare(archive, first, last):
    """Call again for a reset; never reuses an exhausted witness tape."""
    require(type(first) is int and type(last) is int
            and 0 <= first <= last < len(archive.boundaries), 'archive boundary range')
    old, new = archive.boundaries[first], archive.boundaries[last]
    work = dict(ancestor_steps=0, metadata_rows=0, initial_metadata_rows=0, routing_slots=0,
                net_generation_passes=0, net_disclosures=0, net_query_visits=0,
                net_body_hashes=0, net_pairs=0, chronicle_subtree_reads=0,
                chronicle_fringe_hashes=0, chronicle_atoms=0, chronicle_opaques=0,
                raw_records=0, decoded_bytes=0, rows=0, updates=0, control_bits=0)
    if old.raw_count == new.raw_count:
        require(old == new, 'nonidentity empty interval')
        return Sources(old, new, iter(()), Packet(), work)
    require(0 <= old.raw_count < new.raw_count <= len(archive.raw.values)
            and 0 <= old.net.cut < new.net.cut <= len(archive.rows.values)
            and 0 <= old.net.slots <= new.net.slots <= len(archive.parents)
            and new.net.cut - 1 <= len(archive.updates), 'incomplete archived interval')
    start, stop = old.net.slots, new.net.slots
    ancestors = []
    for slot in range(start, stop):
        parent = archive.parents[slot]
        require(type(parent) is int and 0 <= parent < slot, 'invalid birth parent')
        ancestors.append(parent if parent < start else ancestors[parent - start])
    work['ancestor_steps'] = stop - start
    slot_by_key = {}
    for position in range(old.net.cut, new.net.cut):
        row = archive.rows.values[position]
        work['metadata_rows'] += 1
        if row.kind == 'event':
            require(0 <= row.slot < stop and
                    (row.key not in slot_by_key or slot_by_key[row.key] == row.slot),
                    'inconsistent historical slot')
            slot_by_key[row.key] = row.slot
    slots = tuple(sorted({s if s < start else ancestors[s - start]
                          for s in slot_by_key.values()}))
    positions, preparation = net_read(old.net, slots, net_open(old.net, slots, archive.net_bodies, work))
    require(all(type(p) is int for p in positions), 'missing archived old slot')
    work['preparation_verifier'] = preparation
    indices = tuple(sorted(set(positions)))
    keys = [(0, archive.rows.values[p].slot, p) for p in positions]
    work['initial_metadata_rows'] = len(keys)
    work['metadata_rows'] += len(keys)
    for position in range(old.net.cut, new.net.cut):
        row = archive.rows.values[position]
        work['metadata_rows'] += 1
        keys.append((0, row.slot, row.position))
    size = 1 << (max(1, len(keys)) - 1).bit_length()
    keys.extend([(1, 0, 0)] * (size - len(keys)))
    permutation = [0] * size
    for destination, source in enumerate(sorted(range(size), key=keys.__getitem__)):
        permutation[source] = destination
    work['routing_slots'] = size

    def records():
        for index in range(old.raw_count, new.raw_count):
            raw = bytes.fromhex(archive.raw.values[index])
            work['raw_records'] += 1
            work['decoded_bytes'] += len(raw)
            yield raw

    def rows():
        for position in range(old.net.cut, new.net.cut):
            work['rows'] += 1
            yield archive.rows.values[position]

    def updates():
        for position in range(old.net.cut - 1, new.net.cut - 1):
            work['updates'] += 1
            yield archive.updates[position]

    def controls():
        for bit in configure(permutation):
            work['control_bits'] += 1
            yield bit

    packet = Packet(slots, net_open(old.net, slots, archive.net_bodies, work),
                    chronicle_open(archive.rows, old.net.cut, indices, work),
                    archive.raw.frontier(old.raw_count), archive.rows.frontier(old.net.cut),
                    rows(), updates(), controls())
    return Sources(old, new, records(), packet, work)
