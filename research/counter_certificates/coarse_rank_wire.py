"""Canonical detached rank packets for the finite SHA-256 summary profile."""

from coarse_rank_accelerated import AcceleratedSuite
from coarse_rank_catalog import Boundaries, Chunk, neighbors
from coarse_rank_summaries import (
    Closed, Lookup, Receipt, RowVector, Step, check_request, final_row, read, step_count,
)
from coarse_rank_tape import Opening
from linear_belt import Topology
from packed_digit_runs import require


MAGIC = b'CRS1'
DIGEST_BYTES = 32


def position_width(p):
    return ((p.tape_limit-1).bit_length()+7)//8


def encode(p, pin, slot, proof):
    read(p, pin, slot, proof)
    packet = bytearray(MAGIC)

    def integer(value, width):
        packet.extend(value.to_bytes(width, 'little'))

    def opening(opened):
        integer(opened.position, position_width(p))
        if opened.entry.kind == b'V':
            for field in opened.entry.fields:
                integer(field, p.count_bytes)
        packet.extend(opened.entry.root)
        for sibling in opened.path:
            packet.extend(sibling)

    def chunk(cell):
        packet.extend(cell.body)
        for sibling in cell.siblings:
            packet.extend(sibling)

    for step in proof.levels:
        if step.closed is not None:
            opening(step.closed.anchor)
            if step.closed.dense is not None:
                root, cell = step.closed.dense
                packet.extend(root)
                chunk(cell)
            for root, bounds in step.closed.catalogs:
                packet.extend(root)
                integer(bounds.left, p.count_bytes)
                integer(bounds.right, p.count_bytes)
                for cell in bounds.chunks:
                    chunk(cell)
        if step.tail is not None:
            opening(step.tail.posting)
            for count, digits in step.tail.fields:
                integer(count, p.count_bytes)
                integer(digits, p.tail_bytes)
    opening(proof.posting)
    return bytes(packet)


class PacketReader:
    def __init__(self, p, pin, packet):
        require(type(packet) is bytes, 'rank packet type')
        self.p, self.pin, self.packet, self.offset = p, pin, packet, 0
        require(self.take(len(MAGIC)) == MAGIC, 'rank packet format')
        self.topology = Topology(pin.items)

    def take(self, size):
        end = self.offset+size
        require(end <= len(self.packet), 'truncated rank packet')
        part = self.packet[self.offset:end]
        self.offset = end
        return part

    def integer(self, width):
        return int.from_bytes(self.take(width), 'little')

    def opening(self, frontier=None):
        position = self.integer(position_width(self.p))
        require(position < self.pin.items, 'rank receipt position')
        if frontier is None:
            fields = tuple(self.integer(self.p.count_bytes) for _ in range(3))
            kind = b'V'
        else:
            fields, kind = frontier, b'F'
        receipt = Receipt(kind, fields, self.take(DIGEST_BYTES))
        node, depth = self.topology.root, 0
        while node.count > 1:
            left, right = self.topology.children(node)
            node = left if position < right.start else right
            depth += 1
        path = tuple(self.take(DIGEST_BYTES) for _ in range(depth))
        return Opening(position, receipt, path)

    def chunk(self, shape, size):
        body = self.take(size)
        return Chunk(body, tuple(self.take(DIGEST_BYTES) for _ in range(shape.depth)))

    def catalog(self, size):
        p = self.p
        shape = p.sorted(size)
        root = self.take(DIGEST_BYTES)
        left, right = self.integer(p.count_bytes), self.integer(p.count_bytes)
        ids = sorted({i//shape.per_chunk for i in neighbors(size, left, right)})
        chunks = []
        for i in ids:
            nwords = (shape.length(i)+p.layout.lanes-1)//p.layout.lanes
            chunks.append(self.chunk(shape, nwords*shape.word_bytes))
        return root, Boundaries(left, right, tuple(chunks))

    def step(self, slot, depth, x):
        p = self.p
        r = x % p.group
        z, y = x-r, x-x%p.period
        closed = tail = None
        if z:
            anchor = self.opening((depth, p.prefix(slot, depth), z))
            dense = None
            if y:
                digit = p.prefix(slot, depth+1) % p.radix
                shape = p.dense()
                size = shape.length(digit//shape.per_chunk)*shape.width
                dense = self.take(DIGEST_BYTES), self.chunk(shape, size)
            catalogs = tuple(self.catalog(size) for _, size in p.covering(x))
            closed = Closed(anchor, dense, catalogs)
        if r:
            posting = self.opening()
            fields = tuple((self.integer(p.count_bytes), self.integer(p.tail_bytes))
                           for _ in range(p.depth))
            tail = RowVector(posting, fields)
        return Step(closed, tail)


def decode(p, pin, slot, packet):
    check_request(p, pin, slot)
    reader = PacketReader(p, pin, packet)
    x, levels = pin.rows, []
    for depth in range(p.depth):
        step = reader.step(slot, depth, x)
        x = step_count(p, pin, slot, depth, x, step)
        levels.append(step)
    posting = reader.opening()
    require(reader.offset == len(packet), 'trailing rank bytes')
    return Lookup(tuple(levels), posting), final_row(p, pin, slot, x, posting)


class WireSuite(AcceleratedSuite):
    def present_slot(self, pin, slot, proof):
        return encode(self.rank, pin, slot, proof)

    def read_slot(self, pin, slot, packet):
        _, ordinal = decode(self.rank, pin, slot, packet)
        return ordinal
