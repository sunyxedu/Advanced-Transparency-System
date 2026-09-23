"""Exact grouped-catalog diagnostic; not a packed archive or log backend.

The group selector uses Python dictionaries and unbounded integer masks.
Merges run synchronously. Native catalog construction is a reference oracle;
this module does not implement ball inheritance or deamortized publication.
"""

from dataclasses import dataclass
from hashlib import sha256
from itertools import chain
from typing import Iterable


def u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


@dataclass(frozen=True, slots=True)
class Record:
    key: int
    payload: bytes

    def digest(self, position: int) -> bytes:
        return sha256(b"record\x00" + u64(self.key) + u64(position)
                      + u64(len(self.payload)) + self.payload).digest()


@dataclass(frozen=True, slots=True)
class Value:
    count: int
    digest: bytes
    first: int
    first_digest: bytes
    last: int
    last_digest: bytes

    def __post_init__(self) -> None:
        if any(len(digest) != 32 for digest in
               (self.digest, self.first_digest, self.last_digest)):
            raise ValueError("value digests must be exactly 32 bytes")
        for integer in (self.count, self.first, self.last):
            u64(integer)

    def encode(self) -> bytes:
        return (u64(self.count) + self.digest + u64(self.first)
                + self.first_digest + u64(self.last) + self.last_digest)


@dataclass(frozen=True, slots=True)
class Group:
    key: int
    start: int
    height: int
    value: Value
    left: int | None = None
    right: int | None = None


@dataclass(slots=True)
class Block:
    start: int
    height: int
    roots: dict[int, int]


def branch_address(position: int, height: int, mask: int) -> tuple[int, int]:
    """Canonical interval for the highest published branch at/below height."""
    if min(position, height, mask) < 0:
        raise ValueError("negative position, height or mask")
    below = mask & ((1 << (height + 1)) - 1)
    branch = max(0, below.bit_length() - 1)
    return (position >> branch) << branch, branch


class GroupArchive:
    def __init__(self) -> None:
        self.records: list[Record] = []
        self.references: list[bytes] = []
        self.masks: list[int] = []
        self.groups: list[Group] = []
        self.identities: dict[tuple[int, int, int], int] = {}
        self.cover: dict[int, Block] = {}
        self.mask_updates = 0
        self.references_hashed = 0

    def positions(self, group_id: int) -> Iterable[int]:
        stack = [group_id]
        while stack:
            node = self.groups[stack.pop()]
            if node.left is None:
                yield node.start
            else:
                assert node.right is not None
                stack.extend((node.right, node.left))

    def _value(self, positions: Iterable[int], branch: int = 0) -> Value:
        digest = sha256(b"list\x00")
        count = 0
        first = last = -1
        for position in positions:
            if not count:
                first = position
            last = position
            count += 1
            digest.update(self.references[position])
            self.references_hashed += 1
            if branch:
                self.masks[position] |= 1 << branch
                self.mask_updates += 1
        assert count
        return Value(count, digest.digest(), first, self.references[first],
                     last, self.references[last])

    def _store(self, group: Group) -> int:
        identity = group.key, group.start, group.height
        assert identity not in self.identities
        group_id = len(self.groups)
        self.identities[identity] = group_id
        self.groups.append(group)
        return group_id

    def append(self, record: Record) -> None:
        position = len(self.records)
        reference = record.digest(position)
        self.records.append(record)
        self.references.append(reference)
        self.masks.append(0)
        leaf = self._store(Group(record.key, position, 0,
                                 self._value((position,))))
        block = Block(position, 0, {record.key: leaf})
        while block.height in self.cover:
            left = self.cover.pop(block.height)
            size = 1 << block.height
            assert left.start + size == block.start
            assert left.start % (2 * size) == 0
            height = block.height + 1
            roots = left.roots.copy()
            for key, right_id in block.roots.items():
                if key not in roots:
                    roots[key] = right_id
                    continue
                left_id = roots[key]
                value = self._value(chain(self.positions(left_id),
                                          self.positions(right_id)), height)
                roots[key] = self._store(Group(key, left.start, height, value,
                                               left_id, right_id))
            block = Block(left.start, height, roots)
        self.cover[block.height] = block

    def resolve(self, position: int, height: int) -> int:
        if position < 0 or position >= len(self.records) or height < 0:
            raise ValueError("invalid position or height")
        end = ((position >> height) + 1) << height
        if end > len(self.records):
            raise ValueError("interval has not completed")
        start, branch = branch_address(position, height, self.masks[position])
        return self.identities[self.records[position].key, start, branch]


def leaf_hash(key: int, value: Value) -> bytes:
    return sha256(b"leaf\x00" + u64(key) + value.encode()).digest()


def internal_hash(separator: int, left: bytes, right: bytes) -> bytes:
    return sha256(b"internal\x00" + u64(separator) + left + right).digest()


EMPTY = sha256(b"empty\x00").digest()


@dataclass(frozen=True, slots=True)
class Proof:
    terminal: tuple[int, Value] | None
    path: tuple[tuple[int, bytes], ...]


@dataclass(frozen=True, slots=True)
class Catalog:
    digest: bytes
    terminal: tuple[int, Value] | None = None
    separator: int | None = None
    left: "Catalog | None" = None
    right: "Catalog | None" = None

    @classmethod
    def build(cls, entries: list[tuple[int, Value]]) -> "Catalog":
        if any(entries[i - 1][0] >= entries[i][0]
               for i in range(1, len(entries))):
            raise ValueError("catalog entries must have strictly increasing keys")

        def build_range(lo: int, hi: int) -> "Catalog":
            if lo == hi:
                return cls(EMPTY)
            if lo + 1 == hi:
                return cls(leaf_hash(*entries[lo]), terminal=entries[lo])
            mid = (lo + hi) // 2
            left, right = build_range(lo, mid), build_range(mid, hi)
            separator = entries[mid][0]
            return cls(internal_hash(separator, left.digest, right.digest),
                       separator=separator, left=left, right=right)

        return build_range(0, len(entries))

    def prove(self, key: int) -> Proof:
        node = self
        path = []
        while node.separator is not None:
            assert node.left is not None and node.right is not None
            if key < node.separator:
                path.append((node.separator, node.right.digest))
                node = node.left
            else:
                path.append((node.separator, node.left.digest))
                node = node.right
        return Proof(node.terminal, tuple(path))


def verify(root: bytes, key: int, expected: Value | None, proof: Proof) -> bool:
    if proof.terminal is None:
        answer, digest = None, EMPTY
    else:
        terminal_key, value = proof.terminal
        answer = value if key == terminal_key else None
        digest = leaf_hash(terminal_key, value)
    if answer != expected:
        return False
    for separator, sibling in reversed(proof.path):
        if len(sibling) != 32:
            return False
        digest = (internal_hash(separator, digest, sibling) if key < separator
                  else internal_hash(separator, sibling, digest))
    return digest == root
