#!/usr/bin/env python3
"""Myers (1983) list + hash diagnostic for certified selector pages.

The persistent-list algorithm is prior art. One immutable cell binds both
an entry and its version metadata; every append hashes exactly one cell.
This is a finite correctness/counting fixture, not a timing experiment,
complete log, hash-security estimate, reclamation or balanced-tree backend.
"""

import argparse
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import random
import struct


DOMAIN = b'ats-research-myers-page-v1\x00'
WORD_BYTES = 32
NIL_INPUT = DOMAIN + b'empty\x00'
NIL = hashlib.sha256(NIL_INPUT).digest()
CELL_BYTES = 7*8 + 2*32 + 1+8+WORD_BYTES+32


def uints(*xs):
    return struct.pack('>'+'Q'*len(xs), *xs)


def hash_cell(body):
    return hashlib.sha256(DOMAIN+b'cell\x00'+body).digest()


def compression_blocks(length):
    # SHA-256 padding includes one 0x80 byte and an eight-byte bit length.
    return (length+9+63)//64


class Ledger:
    def __init__(self):
        self.calls = self.input_bytes = self.blocks = 0

    def cell(self, body):
        self.calls += 1
        size = len(DOMAIN)+5+len(body)
        self.input_bytes += size
        self.blocks += compression_blocks(size)
        return hash_cell(body)


@dataclass(frozen=True)
class Context:
    node: int
    page: int
    capacity: int


@dataclass(frozen=True)
class Metadata:
    complete: int = 0
    version: int = 0
    selectors: int = 0
    extra: bytes = bytes(32)

    def encode(self):
        assert self.complete in (0, 1) and len(self.extra) == 32
        return (bytes([self.complete])+uints(self.version)
                +self.selectors.to_bytes(WORD_BYTES, 'big')+self.extra)


@dataclass(frozen=True)
class Cell:
    context: Context
    length: int
    slot: int
    value: int
    jump: int
    previous_hash: bytes
    jump_hash: bytes
    metadata: Metadata

    def encode(self):
        c = self.context
        assert len(self.previous_hash) == len(self.jump_hash) == 32
        return (uints(c.node, c.page, c.capacity, self.length,
                      self.slot, self.value, self.jump)
                +self.previous_hash+self.jump_hash+self.metadata.encode())


def decode(body):
    if not isinstance(body, bytes) or len(body) != CELL_BYTES:
        return None
    node, page, capacity, length, slot, value, jump = struct.unpack('>7Q', body[:56])
    complete = body[120]
    version = struct.unpack('>Q', body[121:129])[0]
    selectors = int.from_bytes(body[129:161], 'big')
    extra = body[161:193]
    if not capacity or slot >= capacity or not length or jump >= length:
        return None
    if complete not in (0, 1):
        return None
    if not complete and (version or selectors or extra != bytes(32)):
        return None
    if jump == 0 and body[88:120] != NIL:
        return None
    if length == 1 and body[56:88] != NIL:
        return None
    if jump == length-1 and body[56:88] != body[88:120]:
        return None
    return Cell(Context(node, page, capacity), length, slot, value, jump,
                body[56:88], body[88:120], Metadata(complete, version, selectors, extra))


def path_cap(prefix):
    return 3*prefix.bit_length()+1  # ceil(log2(prefix+1)) for positive prefix


class Archive:
    def __init__(self, context, ledger):
        self.context, self.ledger = context, ledger
        self.cells, self.hashes = [None], [NIL]

    def append(self, slot, value, metadata=Metadata()):
        a = len(self.cells)-1
        t = self.cells[a].jump if a else 0
        u = self.cells[t].jump if t else 0
        jump = u if a-t == t-u else a
        cell = Cell(self.context, a+1, slot, value, jump,
                    self.hashes[a], self.hashes[jump], metadata)
        before = self.ledger.calls
        hashed = self.ledger.cell(cell.encode())
        self.cells.append(cell)
        self.hashes.append(hashed)
        assert self.ledger.calls == before+1
        return hashed

    def prove(self, prefix, ordinal):
        assert 0 <= ordinal < prefix < len(self.cells)
        target, i, bodies = ordinal+1, prefix, []
        while True:
            cell = self.cells[i]
            bodies.append(cell.encode())
            if i == target:
                break
            i = cell.jump if cell.jump >= target else i-1
        assert len(bodies) <= path_cap(prefix)
        return tuple(bodies)


def verify_position(root, context, prefix, ordinal, proof):
    if not (0 <= ordinal < prefix < 1 << 64):
        return None
    if not proof or len(proof) > path_cap(prefix):
        return None
    target, expected_length, expected_hash = ordinal+1, prefix, root
    for step, body in enumerate(proof):
        cell = decode(body)
        if (cell is None or cell.context != context or cell.length != expected_length
                or hash_cell(body) != expected_hash):
            return None
        if cell.length == target:
            return cell if step == len(proof)-1 else None
        if cell.jump >= target:
            expected_length, expected_hash = cell.jump, cell.jump_hash
        else:
            expected_length, expected_hash = cell.length-1, cell.previous_hash
    return None


@dataclass(frozen=True)
class Version:
    context: Context
    prefix: int
    number: int
    hashed: bytes


def selected(selectors, b, slot):
    bits = (2*b-1).bit_length()
    return (selectors >> (bits*slot)) & (2*b-1)


def verify_field(version, slot, value, proof):
    b = version.context.capacity
    if b not in (1, 2, 4, 8, 16) or not 0 <= slot < b or not b <= version.prefix <= 2*b:
        return False
    if not proof or len(proof) > path_cap(version.prefix):
        return False
    head = decode(proof[0])
    if (head is None or not head.metadata.complete
            or head.metadata.version != version.number
            or head.metadata.selectors >> (b*(2*b-1).bit_length())):
        return False
    # The bounded first record is parsed here; verify_position authenticates it
    # exactly once, together with the selected path. No separate header hash.
    ordinal = selected(head.metadata.selectors, b, slot)
    end = verify_position(version.hashed, version.context, version.prefix, ordinal, proof)
    return end is not None and end.slot == slot and end.value == value


class Pages:
    def __init__(self, b):
        assert b in (1, 2, 4, 8, 16)
        self.b, self.bits = b, (2*b-1).bit_length()
        self.ledger, self.pages, self.versions = Ledger(), [], []
        self.base_entries = self.edit_entries = self.rollovers = 0
        self._base([0]*b)

    def _metadata(self, selectors):
        number = len(self.versions)+1
        return Metadata(1, number, selectors, uints(number, self.b, 19, 23))

    def _publish(self, page):
        cell = page.cells[-1]
        v = Version(page.context, cell.length, cell.metadata.version, page.hashes[-1])
        self.versions.append(v)
        self.current = v
        return v

    def _base(self, values):
        page = Archive(Context(17, len(self.pages), self.b), self.ledger)
        self.pages.append(page)
        selectors = sum(j << (self.bits*j) for j in range(self.b))
        for j, value in enumerate(values):
            meta = self._metadata(selectors) if j == self.b-1 else Metadata()
            page.append(j, value, meta)
        self.base_entries += self.b
        return self._publish(page)

    def set(self, slot, value):
        old, page = self.current, self.pages[-1]
        selector_word = page.cells[old.prefix].metadata.selectors
        if old.prefix == 2*self.b:
            values = [page.cells[selected(selector_word, self.b, j)+1].value
                      for j in range(self.b)]
            values[slot] = value
            self.rollovers += 1
            return self._base(values)
        lane = (2*self.b-1) << (self.bits*slot)
        selectors = (selector_word & ~lane) | (old.prefix << (self.bits*slot))
        page.append(slot, value, self._metadata(selectors))
        self.edit_entries += 1
        return self._publish(page)

    def prove(self, version, slot):
        page = self.pages[version.context.page]
        selector_word = page.cells[version.prefix].metadata.selectors
        return page.prove(version.prefix, selected(selector_word, self.b, slot))


def canonical_jump(n):
    """Independent greedy skew-binary numeral, not the pointer recurrence."""
    weights, w = [], 1
    while w <= n:
        weights.append(w)
        w = 2*w+1
    remaining, lowest = n, 0
    for w in reversed(weights):
        digit, remaining = divmod(remaining, w)
        assert digit in (0, 1, 2)
        if digit:
            lowest = w
    assert remaining == 0
    return n-lowest


def corrupted(body, offset=70):
    altered = bytearray(body)
    altered[offset] ^= 1
    return bytes(altered)


def positions():
    ledger = Ledger()
    a = Archive(Context(29, 31, 16), ledger)
    for i in range(1024):
        a.append(i % 16, i*37+11)
        assert a.cells[-1].jump == canonical_jump(i+1)
    assert ledger.calls == 1024
    rng = random.Random(20261115)
    queries = [(prefix, ordinal) for prefix in range(1, 257) for ordinal in range(prefix)]
    queries += [(prefix, ordinal) for prefix in (257, 511, 512, 513, 1023, 1024)
                for ordinal in range(prefix)]
    queries += [(prefix, rng.randrange(prefix)) for prefix in
                (rng.randint(257, 1024) for _ in range(2048))]
    rejected = max_cells = proof_bytes = 0
    for prefix, ordinal in queries:
        proof = a.prove(prefix, ordinal)
        got = verify_position(a.hashes[prefix], a.context, prefix, ordinal, proof)
        assert got == a.cells[ordinal+1]
        max_cells = max(max_cells, len(proof))
        proof_bytes += sum(map(len, proof))
        # Sample corruption tests separately from exhaustive position checks.
        if (prefix+ordinal) % 17 == 0:
            bad_proofs = [(), proof+(proof[-1],), (corrupted(proof[0]),)+proof[1:],
                          (proof[0][:-1],)+proof[1:], proof[:-1]]
            for bad in bad_proofs:
                assert verify_position(a.hashes[prefix], a.context, prefix, ordinal, bad) is None
                rejected += 1
            for root, context, length in [
                    (NIL, a.context, prefix),
                    (a.hashes[prefix], replace(a.context, page=32), prefix),
                    (a.hashes[prefix], a.context, prefix+1)]:
                assert verify_position(root, context, length, ordinal, proof) is None
                rejected += 1
    return dict(jump_cases=1024, old_position_queries=len(queries), rejected=rejected,
                max_path_cells=max_cells, total_proof_body_bytes=proof_bytes,
                hash_calls=ledger.calls, hash_input_bytes=ledger.input_bytes,
                sha256_compression_blocks=ledger.blocks)


def pages():
    rng, results = random.Random(73), []
    for b in (1, 2, 4, 8, 16):
        for pattern in ('repeated', 'round_robin', 'random'):
            p, values = Pages(b), [0]*b
            snapshots = [(p.current, values[:])]
            for step in range(96):
                slot = 0 if pattern == 'repeated' else step % b if pattern == 'round_robin' else rng.randrange(b)
                # A repeated payload still changes authenticated version metadata.
                value = values[slot] if step % 7 == 0 else step+1
                values[slot] = value
                snapshots.append((p.set(slot, value), values[:]))
            fields = rejected = stale = total_bytes = max_bytes = 0
            for version, expected in snapshots:
                for slot in range(b):
                    proof = p.prove(version, slot)
                    assert verify_field(version, slot, expected[slot], proof)
                    fields += 1
                    size = sum(map(len, proof))
                    total_bytes += size
                    max_bytes = max(max_bytes, size)
                    for v, s, value, malformed in [
                            (version, slot, expected[slot]+1, proof),
                            (replace(version, hashed=NIL), slot, expected[slot], proof),
                            (replace(version, number=version.number+1), slot, expected[slot], proof),
                            (replace(version, context=replace(version.context, page=999)), slot, expected[slot], proof),
                            (version, slot, expected[slot], proof+(proof[-1],)),
                            (version, slot, expected[slot], (corrupted(proof[0], 129),)+proof[1:])]:
                        assert not verify_field(v, s, value, malformed)
                        rejected += 1
                    page = p.pages[version.context.page]
                    latest = selected(page.cells[version.prefix].metadata.selectors, b, slot)
                    for ordinal in range(latest-1, -1, -1):
                        entry = page.cells[ordinal+1]
                        if entry.slot == slot:
                            # This is a valid opening of a genuine older entry at
                            # the SAME root, not a fabricated record or wrong hash.
                            wrong = page.prove(version.prefix, ordinal)
                            assert verify_position(version.hashed, page.context,
                                                   version.prefix, ordinal, wrong) == entry
                            assert not verify_field(version, slot, entry.value, wrong)
                            stale += 1
                            break
            entries = sum(len(a.cells)-1 for a in p.pages)
            assert p.ledger.calls == entries == p.base_entries+p.edit_entries
            assert (p.base_entries-b) <= p.edit_entries
            results.append(dict(capacity=b, pattern=pattern, versions=len(snapshots),
                                fields=fields, rejections=rejected, genuine_stale_rejections=stale,
                                rollovers=p.rollovers, base_entries=p.base_entries,
                                edit_entries=p.edit_entries, hash_calls=p.ledger.calls,
                                hash_input_bytes=p.ledger.input_bytes,
                                sha256_compression_blocks=p.ledger.blocks,
                                total_proof_body_bytes=total_bytes, max_proof_body_bytes=max_bytes))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = dict(scope='prior Myers list + certified selectors; exact correctness/counts; no timings',
                  source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  body_bytes_per_cell=CELL_BYTES,
                  nil_profile_hash_calls=1,
                  nil_profile_compression_blocks=compression_blocks(len(NIL_INPUT)),
                  positions=positions(), pages=pages())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(position_queries=result['positions']['old_position_queries'],
                          field_queries=sum(x['fields'] for x in result['pages']),
                          rejections=result['positions']['rejected']+sum(
                              x['rejections']+x['genuine_stale_rejections'] for x in result['pages']),
                          page_scenarios=len(result['pages']), output=str(args.output))))


if __name__ == '__main__':
    main()
