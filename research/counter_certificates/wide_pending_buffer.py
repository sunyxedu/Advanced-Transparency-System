"""Fusion routing headers over cyclic, packed, immutable short pages.

This research emulator keeps physical address words separate from digest
width. Current fields use a balanced fusion microtree; each receive captures
one full routing pool and bounded-word selectors. No timing claim is made.
"""

from collections import Counter
from dataclasses import dataclass

import check_selective_packed_buffer as base
from check_dynamic_fusion_node import Invalid
from fusion_microtree import MicroProfile, MicroTree, View


class Profile(base.Profile):
    def __init__(self, word_bits, arity, fanout, packing):
        assert fanout >= 2 and not fanout & (fanout-1) and fanout <= 2*arity
        assert 1 <= packing <= word_bits and not packing & (packing-1)
        self.b, self.t = fanout, packing
        self.p = 4*fanout*packing
        self.micro = MicroProfile.make(word_bits, arity, self.p)
        self.word_bytes = word_bits//8
        self.limit = 1 << word_bits
        # Explicit framing constant: all bodies, including the full control
        # pool and four page digests, fit sixteen of these digest widths.
        self.digest_bytes = 64*max(1, 2*fanout//arity)*packing*self.word_bytes
        self.identity = (b'wide-v1\x00'+fanout.to_bytes(4, 'big')+
                         packing.to_bytes(4, 'big')+word_bits.to_bytes(4, 'big')+
                         arity.to_bytes(4, 'big'))
        self.ordinal_bits = self.p.bit_length()
        self.ordinal_mask = (1 << self.ordinal_bits)-1
        self.page_flag = 1 << self.ordinal_bits
        self.lane = 1 << (self.ordinal_bits+1).bit_length()
        assert self.lane <= word_bits
        self.mask = (1 << self.lane)-1
        self.lanes_per_word = word_bits//self.lane
        self.selector_words = (self.p+self.lanes_per_word-1)//self.lanes_per_word
        self.clear_mask = ((self.limit-1)//self.mask)*self.ordinal_mask
        self.header_bytes = ((10+self.selector_words)*self.word_bytes+
                             self.micro.body_bytes+4*self.digest_bytes)
        assert self.header_bytes <= 16*self.digest_bytes
        self.nil = self.hash(b'nil', b'')

    def selected(self, selectors, slot):
        assert 0 <= slot < self.p
        word, lane = divmod(slot, self.lanes_per_word)
        value = (selectors[word] >> (lane*self.lane)) & self.mask
        return value >> self.ordinal_bits, value & self.ordinal_mask


class Ledger(base.Ledger):
    def hash(self, tag, body):
        assert len(body) <= 16*self.p.digest_bytes
        self.calls += 1
        self.bytes += len(base.DOMAIN)+len(self.p.identity)+len(tag)+1+len(body)
        self.maximum = max(self.maximum, len(body))
        return self.p.hash(tag, body)


@dataclass(frozen=True)
class Header:
    owner: int
    serial: int
    selectors: tuple
    pages: tuple
    routing: bytes

    def encode(self, p):
        return (p.words(self.owner, self.serial)+p.words(*self.selectors)+self.routing+
                b''.join(desc.encode(p) for desc in self.pages))


@dataclass(frozen=True)
class Query:
    header: Header
    openings: tuple
    answer: object


class FieldHeader:
    """Adapter to the unchanged typed short-field proof verifier."""

    count = 1

    def __init__(self, header, slot):
        self.header, self.physical = header, slot
        self.pages = header.pages

    def slot(self, p, rank):
        assert rank == 0
        return self.physical

    def selected(self, p, slot):
        return p.selected(self.header.selectors, slot)


class Pending:
    def __init__(self, profile, owner=7):
        self.p, self.owner = profile, owner
        self.tree = MicroTree(profile.micro)
        self.ledger = Ledger(profile)
        self.values = [base.Field(i, None, None) for i in range(profile.p)]
        self.free = list(reversed(range(profile.p)))
        self.selectors = [0]*profile.selector_words
        self.pages, self.checkpoints, self.events = [], [], Counter()
        self.cursor = 0
        initial = self.new_page()
        for field in self.values:
            initial.append(field)
            self.select(field.slot, field.slot)
        self.base = initial.describe()
        self.fresh = self.new_page()
        self.capture()
        self.initial_hashes = self.ledger.calls
        assert self.initial_hashes == 3*profile.p//profile.t+1

    def new_page(self):
        page = base.Page(self.owner, len(self.pages), self.ledger)
        self.pages.append(page)
        return page

    def select(self, slot, value):
        p = self.p
        assert 0 <= slot < p.p and 0 <= value <= p.mask
        word, lane = divmod(slot, p.lanes_per_word)
        offset = lane*p.lane
        self.selectors[word] = ((self.selectors[word] & ~(p.mask << offset)) |
                                (value << offset))
        assert self.selectors[word] < p.limit
        self.events['selector_word_updates'] += 1

    def append_field(self, field):
        ordinal = self.fresh.append(field)
        assert ordinal < 2*self.p.p
        self.select(field.slot, ordinal | self.p.page_flag)
        self.events['short_entries'] += 1

    def edit(self, key, row):
        slot = self.tree.find(key)
        if row is None:
            assert slot is not None and self.tree.delete(key)
            self.free.append(slot)
            self.values[slot] = base.Field(slot, None, None)
            self.events['deletions'] += 1
        else:
            if slot is None:
                slot = self.free.pop()
                assert self.tree.insert(key, slot)
                self.events['insertions'] += 1
            else:
                self.events['replacements'] += 1
            self.values[slot] = base.Field(slot, key, row)
        self.append_field(self.values[slot])
        for _ in range(4):
            if self.cursor == self.p.p:
                break
            self.append_field(self.values[self.cursor])
            self.cursor += 1
        if self.cursor == self.p.p:
            self.base = self.fresh.describe()
            for i in range(len(self.selectors)):
                self.selectors[i] &= self.p.clear_mask
            self.events['selector_clear_words'] += len(self.selectors)
            self.events['page_cycles'] += 1
            self.fresh, self.cursor = self.new_page(), 0

    def capture(self):
        h = Header(self.owner, len(self.checkpoints), tuple(self.selectors),
                   (self.base, self.fresh.describe()), self.tree.capture())
        body = h.encode(self.p)
        assert len(body) == self.p.header_bytes
        root = self.ledger.hash(b'wide-header', body)
        self.checkpoints.append((root, h))
        self.events['captured_selector_words'] += len(self.selectors)
        return len(self.checkpoints)-1

    def receive(self, operations):
        p = self.p
        if type(operations) not in (tuple, list) or not 1 <= len(operations) <= 2*p.t:
            raise ValueError('receive length')
        # Only this batch's keys are kept in the validation overlay. It does
        # not copy the entire current map before each receive.
        overlay, count = {}, self.tree.count
        for op in operations:
            if type(op) not in (tuple, list) or len(op) != 2:
                raise ValueError('operation')
            key, row = op
            if not base.integer(key, p.limit) or (row is not None and not base.integer(row, p.limit)):
                raise ValueError('key/row')
            present = overlay[key] if key in overlay else self.tree.find(key) is not None
            if row is None and not present:
                raise ValueError('missing deletion')
            count += (1 if row is not None else 0)-int(present)
            overlay[key] = row is not None
            if count > p.p:
                raise ValueError('capacity')
        before, entries, cycles = self.ledger.calls, self.events['short_entries'], self.events['page_cycles']
        for key, row in operations:
            self.edit(key, row)
        checkpoint = self.capture()
        assert self.ledger.calls-before <= 40
        assert self.events['short_entries']-entries <= 5*len(operations)
        assert self.events['page_cycles']-cycles <= 2
        self.events['max_receive_hashes'] = max(self.events['max_receive_hashes'], self.ledger.calls-before)
        self.events['receives'] += 1
        self.events['mutations'] += len(operations)
        return checkpoint

    def detach(self):
        pages = tuple(base.FrozenPage(tuple(page.entries), tuple(page.log.chunks),
                                     tuple(page.log.heads)) for page in self.pages)
        return Archive(self.p, pages, tuple(self.checkpoints))


class Archive:
    def __init__(self, profile, pages, checkpoints):
        self.p, self.pages, self.checkpoints = profile, pages, checkpoints

    def opening(self, h, slot):
        p = self.p
        code, ordinal = p.selected(h.selectors, slot)
        desc = h.pages[code]
        page = self.pages[desc.page]
        group = ordinal//p.t
        if group < desc.full:
            chunk = page.chunks[group]
            position = base.prove_position(page.heads[desc.full], desc.full, group)
        else:
            chunk = base.Chunk(desc.owner, desc.page, group,
                               page.entries[desc.full*p.t:desc.prefix(p)])
            position = None
        return base.Opening(0, chunk, position)

    def query(self, checkpoint, key):
        _, h = self.checkpoints[checkpoint]
        openings = []

        def fetch(slot):
            proof = self.opening(h, slot)
            openings.append(proof)
            _, ordinal = self.p.selected(h.selectors, slot)
            field = proof.chunk.fields[ordinal % self.p.t]
            assert field.slot == slot and field.key is not None
            return field.key, field.row

        lower, _ = View(self.p.micro, h.routing).query(key, fetch)
        answer = lower[1] if lower is not None and lower[0] == key else None
        return Query(h, tuple(openings), answer)


def bounded_header(p, h):
    if type(h) is not Header or not all(base.integer(x, p.limit) for x in (h.owner, h.serial)):
        return False
    if (type(h.selectors) is not tuple or len(h.selectors) != p.selector_words
            or any(not base.integer(x, p.limit) for x in h.selectors)
            or type(h.routing) is not bytes or len(h.routing) != p.micro.body_bytes
            or type(h.pages) is not tuple or len(h.pages) != 2):
        return False
    used = p.p % p.lanes_per_word
    if used and h.selectors[-1] >> (used*p.lane):
        return False
    for desc in h.pages:
        if type(desc) is not base.Descriptor:
            return False
        if not all(base.integer(x, p.limit) for x in (desc.owner, desc.page, desc.full, desc.tail_length)):
            return False
        if desc.owner != h.owner or desc.full > 2*p.p//p.t or desc.tail_length >= p.t or desc.prefix(p) >= 2*p.p:
            return False
        if any(type(x) is not bytes or len(x) != p.digest_bytes for x in (desc.root, desc.tail_hash)):
            return False
        if (not desc.full and desc.root != p.nil) or (not desc.tail_length and desc.tail_hash != p.nil):
            return False
    return p.p <= h.pages[0].prefix(p) and h.pages[0].page != h.pages[1].page


def verify(p, root, key, proof):
    if (not base.integer(key, p.limit) or type(root) is not bytes or len(root) != p.digest_bytes
            or type(proof) is not Query or not bounded_header(p, proof.header)
            or type(proof.openings) is not tuple or len(proof.openings) > p.micro.depth_limit+3
            or (proof.answer is not None and not base.integer(proof.answer, p.limit))):
        return False, None
    h = proof.header
    if p.hash(b'wide-header', h.encode(p)) != root:
        return False, None
    consumed = 0

    def fetch(slot):
        nonlocal consumed
        if consumed == len(proof.openings):
            raise Invalid('missing field')
        op = proof.openings[consumed]
        consumed += 1
        field = base.open_field(p, FieldHeader(h, slot), op)
        if field is None:
            raise Invalid('invalid field proof')
        return field.key, field.row

    try:
        lower, upper = View(p.micro, h.routing).query(key, fetch)
        answer = lower[1] if lower is not None and lower[0] == key else None
        if answer is None and ((lower is not None and lower[0] >= key)
                               or (upper is not None and upper[0] <= key)):
            return False, None
        return consumed == len(proof.openings) and answer == proof.answer, answer
    except (Invalid, ValueError, IndexError, AssertionError):
        return False, None
