"""Own-row block roots for auditing an independently authenticated ordinal.

Standard comparison helper, not a latest-key index or raw-source validator.
The private auditor builds every root itself; supplied roots are never used.
The positional backend is the existing prior-art Merkle Mountain Belt.
"""

from dataclasses import dataclass
from hashlib import sha256

from linear_belt import Domains, Manager, Store, Work, verify_inclusion


@dataclass(frozen=True)
class Profile:
    source: bytes
    block_size: int
    counter_bits: int = 24

    def __post_init__(self):
        assert type(self.source) is bytes and len(self.source) == 32
        assert type(self.counter_bits) is int and 2 <= self.counter_bits <= 56
        assert type(self.block_size) is int and 1 <= self.block_size <= self.limit
        assert self.block_size & (self.block_size-1) == 0

    @property
    def limit(self):
        return (1 << self.counter_bits)-1

    @property
    def identity(self):
        return sha256(b'ats-audit-row-block-profile/v1\0'+self.source+
                      self.block_size.to_bytes(8, 'big')+
                      self.counter_bits.to_bytes(8, 'big')).digest()

    def domains(self, block):
        assert type(block) is int and 0 <= block <= self.limit
        context = sha256(b'ats-audit-row-block/v1\0'+self.source+
                         self.block_size.to_bytes(8, 'big')+
                         self.counter_bits.to_bytes(8, 'big')+
                         block.to_bytes(8, 'big')).hexdigest()
        return Domains(context, 'canonical-row-block')


@dataclass(frozen=True)
class Opening:
    profile: bytes
    block: int
    count: int
    payload: bytes
    siblings: tuple


class Provider:
    def __init__(self, profile):
        self.profile, self.count = profile, 0
        self.blocks, self.detached = [], False

    def append(self, payload):
        p = self.profile
        assert not self.detached and type(payload) is bytes and self.count < p.limit
        block, index = divmod(self.count, p.block_size)
        if index == 0:
            self.blocks.append(Store(p.domains(block), p.block_size))
        store = self.blocks[block]
        assert store.count == index
        store.append(payload)
        self.count += 1

    def open(self, ordinal, work=None):
        assert type(ordinal) is int and 0 <= ordinal < self.count
        block, index = divmod(ordinal, self.profile.block_size)
        store = self.blocks[block]
        return Opening(self.profile.identity, block, store.count, store.items[index],
                       tuple(store.inclusion(index, store.count, work)))

    def detach(self):
        for store in self.blocks:
            store.manager.peaks = store.manager.regions = store.manager.pairs = None
        self.detached = True

    def accounting(self):
        mountains = sum(len(store.manager.archive) for store in self.blocks)
        assert mountains <= 2*self.count
        assert sum(len(store.items) for store in self.blocks) == self.count
        return dict(rows=self.count, blocks=len(self.blocks), mountains=mountains,
                    payload_references=self.count,
                    payload_bytes=sum(len(payload) for store in self.blocks for payload in store.items))


class Auditor:
    """Append is called ONLY on this role's independently validated row bytes."""
    def __init__(self, profile):
        self.profile, self.count = profile, 0
        self.completed = []
        self.current = Manager(profile.domains(0), False, profile.block_size)
        self.internal_hashes = self.max_internal_hashes = 0

    def append_own_row(self, payload):
        p = self.profile
        assert type(payload) is bytes and self.count < p.limit
        before = self.current.joins
        self.current.append_leaf(self.current.domains.leaf(payload))
        used = self.current.joins-before
        assert used <= 5
        self.internal_hashes += used
        self.max_internal_hashes = max(self.max_internal_hashes, used)
        self.count += 1
        if self.current.count == p.block_size:
            self.completed.append(self.current.root)
            self.current = Manager(p.domains(len(self.completed)), False, p.block_size)

    def read(self, ordinal, opening, work=None):
        try:
            p = self.profile
            assert type(ordinal) is int and 0 <= ordinal < self.count
            assert type(opening) is Opening
            assert type(opening.profile) is bytes and opening.profile == p.identity
            block, index = divmod(ordinal, p.block_size)
            assert type(opening.block) is int and opening.block == block
            count = min(p.block_size, self.count-block*p.block_size)
            assert type(opening.count) is int and opening.count == count
            assert type(opening.payload) is bytes and type(opening.siblings) is tuple
            assert len(opening.siblings) <= 4*(count+1).bit_length()+4
            root = self.completed[block] if block < len(self.completed) else self.current.root
            verify_inclusion(p.domains(block), opening.payload, index, count,
                             root, opening.siblings, work)
            return opening.payload
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
                ValueError, OverflowError):
            return None

    def accounting(self):
        assert len(self.completed) == self.count//self.profile.block_size
        assert self.current.count == self.count % self.profile.block_size
        assert self.current.archive is None
        current = self.current.accounting()
        return dict(rows=self.count, completed_roots=len(self.completed),
                    current=current, internal_hashes=self.internal_hashes,
                    max_internal_hashes=self.max_internal_hashes,
                    historical_payloads_retained=0)
