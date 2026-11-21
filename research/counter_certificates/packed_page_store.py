"""Verify a historical short-slot array using only immutable pages and their original ordinal proofs."""

from struct import pack

from buffered_slot_versions import Pin
import external_prefix_caps as caps
import immutable_run_forest as forest
from packed_digit_runs import require
from vindex_history import uint


class Profile:
    def __init__(self, backend, context, horizon, radix_bits, depth, *, engine=forest):
        total = horizon * depth
        require(uint(total) and total > 0 and 1 <= radix_bits <= 16 and 1 <= depth <= 64 and
                radix_bits * depth <= 64, "invalid packed page dimensions")
        self.horizon, self.bits, self.depth = horizon, radix_bits, depth
        self.degree = 1 << radix_bits
        self.limit = 1 << (radix_bits * depth)
        self.cell_bytes = (total.bit_length() + 7) // 8
        self.page_bytes = self.cell_bytes * self.degree
        self.zero = bytes(self.page_bytes)
        domain = caps.hashed(b"PP-array", context, pack(">QBB", horizon, radix_bits, depth))
        self.engine = engine
        self.forest = engine.Profile(backend, domain, total)

    def inner(self, pin):
        require(isinstance(pin, Pin) and uint(pin.updates) and pin.updates <= self.horizon, "invalid page pin")
        return self.engine.Pin(pin.updates * self.depth, pin.root)

    def leaf(self, rank, body):
        require(type(body) is bytes and len(body) == self.page_bytes, "incorrect packed page width")
        return caps.hashed(b"PP-leaf1", self.forest.context, bytes([rank]), body)

    def offset(self, slot, rank):
        return ((slot >> (self.bits * (rank-1))) % self.degree) * self.cell_bytes

    def field(self, body, offset):
        return int.from_bytes(body[offset:offset+self.cell_bytes], "big")

    def walk(self, pin, slot, load):
        require(uint(slot) and slot < self.limit, "invalid slot")
        order = self.inner(pin).count
        path = []
        for rank in range(self.depth, 0, -1):
            body = load(rank, order) if order else self.zero
            offset = self.offset(slot, rank)
            value = self.field(body, offset)
            require((value == 0 or value < order) if rank > 1 else value <= pin.updates, "invalid earlier page or count")
            path.append((body, offset))
            order = value
        return value, path

    def read_paths(self, pin, slots, packet):
        inner = self.inner(pin)
        require(type(packet) is list and all(uint(s) and s < self.limit for s in slots) and
                all(a < b for a,b in zip(slots,slots[1:])), "invalid page multiproof")
        tape = iter(packet)
        selected = {}

        def load(rank, order):
            key = rank, order
            if key not in selected:
                entry = next(tape, None)
                require(type(entry) is list and len(entry) == 2, "missing old immutable page")
                body, opening = entry
                require(self.engine.read(self.forest, inner, order-1, opening) == self.leaf(rank, body), "incorrect page body")
                selected[key] = body
            return selected[key]

        result = {slot: self.walk(pin, slot, load) for slot in slots}
        marker = object()
        require(next(tape, marker) is marker, "surplus immutable pages")
        return result

    def pages_after(self, pin, version, path):
        require(pin.updates < self.horizon, "page history reached capacity")
        order = self.inner(pin).count
        value = version + 1
        for rank, (body, offset) in enumerate(reversed(path), 1):
            page = body[:offset] + value.to_bytes(self.cell_bytes, "big") + body[offset+self.cell_bytes:]
            yield rank, page
            order += 1
            value = order

    def advance(self, pin, slot, packet):
        require(type(packet) is list and len(packet) == 2 and type(packet[1]) is list and
                len(packet[1]) == self.depth, "bad packed slot transition")
        version, path = self.read_paths(pin, [slot], packet[0])[slot]
        inner = self.inner(pin)
        for (rank, page), proof in zip(self.pages_after(pin, version, path), packet[1], strict=True):
            inner = self.engine.advance(self.forest, inner, self.leaf(rank, page), proof)
        return Pin(pin.updates + 1, inner.root)


class Archive:
    def __init__(self, p):
        self.p = p
        self.store = p.engine.Archive(p.forest)
        self.bodies = [None]
        self.pin = Pin(0, self.store.cuts[0].root)

    def paths(self, pin, slots):
        inner = self.p.inner(pin)
        require(inner.count < len(self.store.cuts) and self.store.cuts[inner.count] == inner, "unretained page cutoff")
        tape, seen = [], set()

        def load(rank, order):
            actual, body = self.bodies[order]
            require(actual == rank, "inconsistent retained page")
            if order not in seen:
                tape.append([body, self.store.opening(inner.count, order-1)])
                seen.add(order)
            return body

        paths = {slot: self.p.walk(pin, slot, load) for slot in slots}
        return paths, tape

    def append(self, slot):
        old = self.pin
        paths, old_proof = self.paths(old, [slot])
        version, path = paths[slot]
        proofs = []
        for rank, body in self.p.pages_after(old, version, path):
            new, evidence = self.store.append(self.p.leaf(rank, body))
            self.bodies.append((rank, body))
            proofs.append(evidence)
        self.pin = Pin(old.updates + 1, new.root)
        return [old_proof, proofs]
