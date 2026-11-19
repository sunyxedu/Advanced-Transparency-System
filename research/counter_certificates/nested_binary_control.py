"""Ordinary single and jointly opened binary Patricia controls over the same nested source summaries."""

from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from struct import unpack

from balance_radix import Head
import joint_binary_map as joint
import nested_postings as hist
import nested_terminal as terminal
from packed_digit_runs import require
import single_posting_merkle as merkle


def head(item):
    if item is None:
        return None
    return Head(item.ref.last+1, item.ref.count, sha256(b"NPBHEAD1"+item.encode()).digest())


def replace_path(root, key, new_head, path):
    new_leaf = merkle.leaf(key, new_head).digest
    if path.occupant is None:
        require(root == merkle.EMPTY and path.head is None and not path.siblings, "bad empty binary path")
        return new_leaf
    occupant = path.occupant
    old = merkle.leaf(occupant, path.head).digest
    new = new_leaf if key == occupant else None
    split = 256-(key ^ occupant).bit_length()
    last = 256
    for bit, sibling in reversed(path.siblings):
        require(0 <= bit < last and merkle.direction(key, bit) == merkle.direction(occupant, bit)
                and type(sibling) is bytes and len(sibling) == 32, "invalid binary write path")
        if new is None and bit < split:
            new = merkle.lift(key, split, new_leaf, old)
        old = merkle.lift(occupant, bit, old, sibling)
        if new is not None:
            new = merkle.lift(key, bit, new, sibling)
        last = bit
    require(old == root, "unbound previous binary root")
    return merkle.lift(key, split, new_leaf, old) if new is None else new


def verify_single(root, rows, paths, updates):
    require(len(rows) == len(paths) == len(updates), "wrong binary batch length")
    for (key, child), path, (old, op) in zip(rows, paths, updates, strict=True):
        require(head(old) == (path.head if path.occupant == key else None), "wrong previous posting head")
        root = replace_path(root, key, head(terminal.append(old, child, op)), path)
    return root


def parse_cut(data):
    stream = BytesIO(data)
    known = {}
    def take(n):
        chunk = stream.read(n)
        require(len(chunk) == n, "truncated binary cut")
        return chunk
    def parse(parent):
        tag = take(1)[0]
        if tag == 0:
            require(parent is None, "empty branch child")
            return None
        if tag == 1:
            return joint.Hidden(take(32))
        if tag == 2:
            key = int.from_bytes(take(32), "big")
            require(key not in known, "duplicate exposed binary leaf")
            known[key] = Head(*unpack(">QQ", take(16)), take(32))
            return merkle.leaf(key, known[key])
        require(tag == 3, "invalid binary cut tag")
        bit = take(1)[0]
        require(parent is None or parent < bit, "invalid binary cut order")
        left, right = parse(bit), parse(bit)
        a = None if type(left) is joint.Hidden else joint.sample(left).key
        b = None if type(right) is joint.Hidden else joint.sample(right).key
        require((a is None or not merkle.direction(a, bit)) and (b is None or merkle.direction(b, bit))
                and (a is None or b is None or (a ^ b).bit_length() == 256-bit), "incorrect binary partition")
        return joint.fork(bit, left, right)
    tree = parse(None)
    require(not stream.read(1), "unused binary cut bytes")
    return tree, known


def verify_joint(root, rows, cut, updates):
    require(len(rows) == len(updates), "wrong shared binary batch length")
    if not rows:
        require(cut == b"", "unused shared binary cut")
        return root
    old, known = parse_cut(cut)
    require((old.digest if old else merkle.EMPTY) == root, "unbound shared binary root")
    changes = {}
    for (key, ref), (before, op) in zip(rows, updates, strict=True):
        require(key not in changes and head(before) == known.get(key), "wrong shared posting head")
        changes[key] = merkle.leaf(key, head(terminal.append(before, ref, op)))
    keys = sorted(changes)
    return joint.merge(old, keys, [changes[k] for k in keys], 0, len(keys)).digest


@dataclass(frozen=True, slots=True)
class Evidence:
    path: merkle.Path
    terminal: terminal.Item | None
    history: tuple


def read(root, key, lo, hi, latest, proof):
    require(type(proof) is Evidence and proof.path.open(root, key) == head(proof.terminal),
            "unbound binary history")
    refs = (proof.terminal.ref,) if proof.terminal is not None else ()
    return hist.read(refs, lo, hi, latest, proof.history)


class Archive:
    def __init__(self, *, joint_only=False):
        self.single = None if joint_only else merkle.Directory()
        self.joint = joint.JointDirectory()
        self.ends = {}

    def add(self, rows, *, referenced_cut=False):
        paths, updates, changes = [], [], {}
        for key, node in rows:
            require(key not in changes, "duplicate in original grouped batch")
            if key not in self.ends:
                self.ends[key] = terminal.Archive()
            end = self.ends[key]
            before = end.top.item if end.top else None
            updates.append((before, end.add(node)))
            changes[key] = head(end.top.item)
            if self.single is not None:
                paths.append(self.single.put(key, changes[key]))
        cut = bytearray()
        if changes:
            ranks = {key:i for i,(key,_) in enumerate(rows)} if referenced_cut else None
            joint.encode_cut(self.joint.put_batch(changes), cut, ranks)
        require(self.single is None or self.single.root == self.joint.root, "binary controls disagree on new state")
        return tuple(paths), bytes(cut), tuple(updates)

    def open(self, key, lo, hi, latest):
        top = self.ends[key].top if key in self.ends else None
        directory = self.joint if self.single is None else self.single
        return Evidence(directory.open(key), top.item if top else None,
                        hist.prove([top.history] if top else [], lo, hi, latest))
