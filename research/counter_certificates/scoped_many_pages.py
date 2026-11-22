"""Join independently checked memory scopes by one address-ordered stream of shared fragments."""

from dataclasses import dataclass
from heapq import heapify, heappop, heappush
from itertools import groupby
from struct import pack

from history_positions import complement
from monotone_graph import Reader
import ordered_positions as ef
from packed_digit_runs import require
from scoped_page_contract import Builder, Desc, Node, Work


@dataclass(slots=True)
class ManyWork:
    groups: int = 0
    fragments: int = 0
    splits: int = 0
    hashes: int = 0


def _shape(d):
    return d.base, d.height, d.count


def _shared_groups(nodes, work):
    pending = [(n.entering.base, -n.entering.height, i, n) for i, n in enumerate(nodes) if n.entering.count]
    heapify(pending)
    while pending:
        base, back_height = pending[0][:2]
        participants = []
        while pending and pending[0][:2] == (base, back_height):
            _, _, i, fragment = heappop(pending)
            participants.append((i, fragment))
        height = -back_height
        nested = pending and pending[0][0] < base + (1 << height)
        if not nested and all(a.leaving.count == b.entering.count and a.leaving.value == b.entering.value
                              for (_, a), (_, b) in zip(participants, participants[1:])):
            yield participants
            continue
        require(height > 0, "different incoming page value across intervening segments")
        for i, fragment in participants:
            for child in fragment.children():
                heappush(pending, (child.entering.base, -child.entering.height, i, child))
            work.splits += 1


def _leaves(node):
    if node.entering.count == 1:
        yield node
    elif node.entering.count:
        for child in node.children():
            yield from _leaves(child)


def _flat_groups(suite, nodes):
    # Starting in time order means that stable radix passes need only sort the address.
    rows = [(i, leaf) for i, n in enumerate(nodes) for leaf in _leaves(n)]
    if rows:
        width = min(suite.bits, max(1, len(rows).bit_length() - 1))
        radix = 1 << width
        for shift in range(0, max(pair[1].entering.base for pair in rows).bit_length(), width):
            counts = [0] * radix
            for _, node in rows:
                counts[(node.entering.base >> shift) % radix] += 1
            offset = 0
            for i, count in enumerate(counts):
                counts[i], offset = offset, offset + count
            ordered = [None] * len(rows)
            for i, node in rows:
                bucket = (node.entering.base >> shift) % radix
                ordered[counts[bucket]] = i, node
                counts[bucket] += 1
            rows = ordered
    for _, group in groupby(rows, key=lambda pair: pair[1].entering.base):
        yield list(group)


def _participants(size, ids):
    if 2*len(ids) > size:
        ids = complement(0, size, ids)
    return ef.encode(0, size, ids)


def _read_participants(reader, k, size):
    require(1 <= k <= size, "invalid number of participating segments")
    n = min(k, size-k)
    _, lower, upper = ef.geometry(0, size, n)
    ids = ef.decode(0, size, n, reader.take(lower + (upper+7)//8))
    return complement(0, size, ids) if 2*k > size else ids


def merge_many(suite, nodes, *, flat=False, work=None, emit_union=None):
    """Return the complete materialized union and an independently replayable certificate."""
    nodes = tuple(nodes)
    require(len(nodes) < 1 << 32, "too many source fragments")
    work = ManyWork() if work is None else work
    operations = Work()
    union = Builder(suite, retain=True, work=operations)
    packet = bytearray(b"SCmany01")
    groups = _flat_groups(suite, nodes) if flat else _shared_groups(nodes, work)
    for group in groups:
        head = group[0][1].entering
        dimensions = head.base, head.height, head.count
        packet.extend(b"\x01" + pack(">QBQI", *dimensions, len(group)))
        packet.extend(_participants(len(nodes), [i for i, _ in group]))
        last = None
        for i, fragment in group:
            old, new = fragment.entering.value, fragment.leaving.value
            require(_shape(fragment.summary) == dimensions and (last is None or last == old),
                    "incompatible spatial fragment")
            if _shape(nodes[i].summary) != dimensions:
                if last is None:
                    packet.extend(old)
                packet.append(old != new)
                if old != new:
                    packet.extend(new)
            last = new
        fragment = Node(head, group[-1][1].leaving)
        union.push(fragment)
        if emit_union is not None:
            emit_union(fragment)
        work.groups += 1
        work.fragments += len(group)
    packet.append(0)
    result = union.finish()
    work.hashes += operations.hashes
    return result, bytes(packet)


def verify_many(suite, descriptors, packet, *, work=None, emit_union=None):
    """Check all inputs. A streaming consumer of fragments may accept only after this returns."""
    return verify_many_reader(suite, descriptors, Reader(packet), work=work, emit_union=emit_union)


def verify_many_reader(suite, descriptors, reader, *, work=None, emit_union=None):
    """Read a bounded proof stream. Its reader must implement take, number and exact end checking."""
    roots = tuple(descriptors)
    require(len(roots) < 1 << 32, "too many authenticated segment roots")
    for d in roots:
        suite.validate(d)
    require(reader.take(8) == b"SCmany01", "wrong multi-segment evidence")
    work = ManyWork() if work is None else work
    operations = Work()
    builders = [Builder(suite, retain=False, work=operations) for _ in roots]
    union = Builder(suite, retain=False, work=operations)
    while (kind := reader.number(1)) != 0:
        require(kind == 1, "unknown spatial group")
        base, height, count = reader.number(8), reader.number(1), reader.number(8)
        ids = _read_participants(reader, reader.number(4), len(roots))
        first = last = None
        for i in ids:
            root = roots[i]
            require(count > 0 and count <= root.count, "fragment outside authenticated segment")
            if (base, height, count) == _shape(root):
                old, new = root.before, root.after
                require(last is None or old == last, "different whole-segment boundary")
            else:
                old = reader.take(32) if last is None else last
                changed = reader.number(1)
                require(changed <= 1, "invalid spatial change flag")
                new = reader.take(32) if changed else old
                require(not changed or old != new, "redundant spatial change")
            d = Desc(base, height, count, old, new)
            suite.validate(d)
            builders[i].push(suite._opaque(d))
            if first is None:
                first = old
            last = new
        combined = Desc(base, height, count, first, last)
        union.push(suite._opaque(combined))
        if emit_union is not None:
            emit_union(combined)
        work.groups += 1
        work.fragments += len(ids)
    reader.done()
    for builder, expected in zip(builders, roots, strict=True):
        require(builder.finish().summary == expected, "incomplete or incorrect authenticated memory scope")
    result = union.finish().summary
    work.hashes += operations.hashes
    return result
