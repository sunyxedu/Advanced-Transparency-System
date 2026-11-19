"""A searchable frozen generation with one authenticated dequeue per local arrival."""

from dataclasses import dataclass
from hashlib import sha256

import nested_bounded_buffer as bounded
import nested_buffer as buf
from nested_postings import Ref
from packed_digit_runs import require
from rfc_typed_belt import Stream, TypedBelt


END = sha256(b"NPFEND01").digest()


@dataclass(frozen=True, slots=True)
class Message:
    key: int
    ref: Ref
    last: bool
    rest: bytes

    def root(self):
        require(type(self.last) is bool and type(self.rest) is bytes and len(self.rest) == 32,
                "bad frozen message")
        return sha256(b"NPFMSG01"+self.key.to_bytes(32, "big")+self.ref.encode()+bytes([self.last])+self.rest).digest()


@dataclass(frozen=True, slots=True)
class State:
    dense: bounded.State
    ranks: int
    sent: int
    chain: bytes


def construct(p, level, active, entries):
    k = len(entries)
    require(0 < k <= p.layout.capacity and active.header.count == p.layout.capacity
            and active.header.lanes == k, "invalid frozen generation")
    tape = TypedBelt(Stream.PAYLOAD)
    identity = 0
    groups = [[] for _ in range(p.arity)]
    for slot, entry in enumerate(entries):
        tape.append_leaf(entry.leaf())
        identity |= slot << (slot*p.layout.rank_bits)
        groups[p.slot(entry.key, level)].append(slot)
    messages, root, ranks, rank = [], END, 0, k
    for group in reversed(groups):
        for j in reversed(range(len(group))):
            rank -= 1
            slot = group[j]
            entry = entries[slot]
            message = Message(entry.key, entry.ref, j+1 == len(group), root)
            messages.append(message)
            root = message.root()
            ranks |= rank << (slot*p.layout.rank_bits)
    dense = bounded.State(active.salt, buf.Header(k, k, active.header.tags, identity, tape.root),
                          active.mode, active.order)
    return State(dense, ranks, 0, root), tuple(reversed(messages))


def release(state, message):
    require(type(state) is State and type(message) is Message and message.root() == state.chain,
            "wrong next frozen message")
    sent = state.sent+1
    size = state.dense.header.count
    require(0 < sent <= size, "frozen send past end")
    if sent == size:
        require(message.last and message.rest == END, "unclosed frozen generation")
        return None
    return State(state.dense, state.ranks, sent, message.rest)


def found(p, state, key, proof):
    if state is None:
        require(proof is None, "unexpected frozen lookup")
        return None
    slot, entry = bounded.locate(p.layout, state.dense, key, proof)
    rank = (state.ranks >> (slot*p.layout.rank_bits)) & p.layout.rank_mask
    return entry if entry is not None and rank >= state.sent else None


class Archive:
    def __init__(self, p, level, active, entries, payloads):
        self.state, self.messages = construct(p, level, active, entries)
        inner = bounded.Archive(p.layout)
        for entry in entries:
            inner.inner.belt.append_leaf(entry.leaf())
            inner.inner.rows.append(entry)
        inner.state = self.state.dense
        inner.inner.state = self.state.dense.header
        inner.inner.layout = p.layout.salted(active.salt)
        require(inner.inner.belt.root == self.state.dense.header.tape, "inconsistent dense archive")
        self.locator = inner
        self.nodes = dict(payloads)

    def lookup(self, key):
        return self.locator.lookup(key)

    def pop(self):
        message = self.messages[self.state.sent]
        self.state = release(self.state, message)
        return message, self.nodes[message.key]
