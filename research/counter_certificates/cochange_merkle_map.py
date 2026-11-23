"""Persistent join-based AVL maps with root-only checking of a stream of sparsely opened node bodies."""

from dataclasses import dataclass
from bisect import bisect_left
from hashlib import sha256
from struct import pack, unpack

from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Ref:
    count: int
    height: int
    digest: bytes

    def wire(self):
        return pack(">QB", self.count, self.height) + self.digest

    @classmethod
    def read(cls, value):
        require(type(value) is bytes and len(value) == 41, "invalid cohort subtree reference")
        n, h = unpack(">QB", value[:9])
        ref = cls(n, h, value[9:])
        require((n == 0 and ref == EMPTY) or 1 <= h <= n, "invalid cohort subtree dimensions")
        return ref


EMPTY = Ref(0, 0, sha256(b"CCempty1").digest())


def node_reference(left, key, value, right):
    require(type(key) is int and 0 <= key < 1 << 256 and type(value) is bytes and 0 < len(value) < 1 << 32
            and abs(left.height - right.height) <= 1, "invalid balanced native cohort node")
    raw = b"CCavl001" + left.wire() + key.to_bytes(32, "big") + pack(">I", len(value)) + value + right.wire()
    return Ref(1 + left.count + right.count, 1 + max(left.height, right.height), sha256(raw).digest())


class Session:
    """Only nodes needed by the executed map operations enter the transition or lookup witness."""

    reference = staticmethod(node_reference)

    def __init__(self, *, store=None, proof=None):
        require((store is None) != (proof is None), "provide either an archive or a detached opening stream")
        self.store = store
        self.incoming = iter(proof) if proof is not None else None
        self.emitted = []
        self.known = {}
        self.creations = 0

    def open(self, ref):
        require(ref != EMPTY, "opened an empty cohort map")
        if ref not in self.known:
            if self.store is not None:
                body = self.store[ref]
                l, k, v, r = body
                self.emitted.append((l.wire(), k.to_bytes(32, "big"), v, r.wire()))
            else:
                wire = next(self.incoming, None)
                require(type(wire) in (tuple, list) and len(wire) == 4 and type(wire[1]) is bytes
                        and len(wire[1]) == 32, "missing authenticated cohort node")
                body = (Ref.read(wire[0]), int.from_bytes(wire[1], "big"), wire[2], Ref.read(wire[3]))
                require(self.reference(*body) == ref, "cohort node does not open the required root")
            self.known[ref] = body
        return self.known[ref]

    def finish(self):
        if self.incoming is not None:
            stop = object()
            require(next(self.incoming, stop) is stop, "unused cohort node material")

    def make(self, l, k, v, r):
        ref = self.reference(l, k, v, r)
        self.creations += 1
        self.known[ref] = l, k, v, r
        if self.store is not None:
            self.store[ref] = self.known[ref]
        return ref

    def balanced(self, l, k, v, r):
        if l.height > r.height + 1:
            ll, lk, lv, lr = self.open(l)
            if ll.height >= lr.height:
                return self.make(ll, lk, lv, self.make(lr, k, v, r))
            a, p, q, b = self.open(lr)
            return self.make(self.make(ll, lk, lv, a), p, q, self.make(b, k, v, r))
        if r.height > l.height + 1:
            rl, rk, rv, rr = self.open(r)
            if rr.height >= rl.height:
                return self.make(self.make(l, k, v, rl), rk, rv, rr)
            a, p, q, b = self.open(rl)
            return self.make(self.make(l, k, v, a), p, q, self.make(b, rk, rv, rr))
        return self.make(l, k, v, r)

    def join(self, l, k, v, r):
        if l.height > r.height + 1:
            a, p, q, b = self.open(l)
            return self.balanced(a, p, q, self.join(b, k, v, r))
        if r.height > l.height + 1:
            a, p, q, b = self.open(r)
            return self.balanced(self.join(l, k, v, a), p, q, b)
        return self.make(l, k, v, r)

    def split(self, old, key):
        if old == EMPTY:
            return EMPTY, None, EMPTY
        l, k, v, r = self.open(old)
        if k == key:
            return l, v, r
        if k < key:
            a, found, b = self.split(r, key)
            return self.join(l, k, v, a), found, b
        a, found, b = self.split(l, key)
        return a, found, self.join(b, k, v, r)

    def pop_min(self, ref):
        l, k, v, r = self.open(ref)
        if l == EMPTY:
            return k, v, r
        key, value, rest = self.pop_min(l)
        return key, value, self.balanced(rest, k, v, r)

    def concatenate(self, l, r):
        if l == EMPTY or r == EMPTY:
            return r if l == EMPTY else l
        k, v, rest = self.pop_min(r)
        return self.join(l, k, v, rest)

    def update(self, tree, changes):
        require(all(a[0] < b[0] for a, b in zip(changes, changes[1:])), "unsorted cohort updates")
        def across(old, a, b):
            if a == b:
                return old
            mid = (a + b) // 2
            k, prior, new = changes[mid]
            left, found, right = self.split(old, k)
            require(found == prior and (prior is not None or new is not None), "incorrect old cohort entry")
            l, r = across(left, a, mid), across(right, mid + 1, b)
            return self.concatenate(l, r) if new is None else self.join(l, k, new, r)
        return across(tree, 0, len(changes))

    def build(self, entries):
        require(all(a[0] < b[0] for a, b in zip(entries, entries[1:])), "unordered complete cohort")
        def subtree(a, b):
            if a == b:
                return EMPTY
            m = (a + b) // 2
            k, v = entries[m]
            return self.make(subtree(a, m), k, v, subtree(m + 1, b))
        return subtree(0, len(entries))

    def find(self, tree, key):
        while tree != EMPTY:
            l, k, v, r = self.open(tree)
            if key == k:
                return v
            tree = l if key < k else r
        return None

    def find_many(self, tree, keys):
        """Each node in the union of the addressed AVL paths is visited once."""
        require(all(a < b for a, b in zip(keys, keys[1:])), "unordered batch lookup")
        found = dict.fromkeys(keys)
        def visit(node, first, last):
            if node == EMPTY or first == last:
                return
            left, k, v, right = self.open(node)
            j = bisect_left(keys, k, first, last)
            hit = j < last and keys[j] == k
            if hit:
                found[k] = v
            visit(left, first, j)
            visit(right, j + hit, last)
        visit(tree, 0, len(keys))
        return found

    def replace(self, tree, changes):
        """Joint immutable value replacements without relaying or rebuilding untouched subtrees."""
        keys = [k for k, _, _ in changes]
        require(all(a < b for a, b in zip(keys, keys[1:])), "unordered fixed-population update")
        def visit(old, a, b):
            if a == b:
                return old
            l, key, value, r = self.open(old)
            j = bisect_left(keys, key, a, b)
            matched = j < b and keys[j] == key
            if matched:
                require(changes[j][1] == value and changes[j][2] is not None, "incorrect joint old value")
                value = changes[j][2]
            return self.make(visit(l, a, j), key, value, visit(r, j + matched, b))
        return visit(tree, 0, len(changes))

    def enumerate(self, tree):
        if tree != EMPTY:
            l, k, v, r = self.open(tree)
            yield from self.enumerate(l)
            yield k, v
            yield from self.enumerate(r)
