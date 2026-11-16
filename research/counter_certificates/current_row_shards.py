"""Standard private current-row Merkle roots, one per stable slot block.

Only current provider nodes and auditor roots are retained. These private
roots are not public historical checkpoints. Hashes and Python objects are
relation diagnostics, not native storage or a concrete security claim.
"""

from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha256, shake_256


def natural(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class Profile:
    source: bytes
    cut: int
    bits: int = 16
    digest_bytes: int = 32
    context: bytes = field(init=False, repr=False)
    empty: tuple = field(init=False, repr=False)

    def __post_init__(self):
        assert type(self.source) is bytes and len(self.source) == 32
        assert type(self.bits) is int and 2 <= self.bits <= 56
        assert natural(self.cut) and self.cut <= self.bits
        assert type(self.digest_bytes) is int and self.digest_bytes in (16, 32, 64)
        context = sha256(b'ats/private-current-row-shards/v1\0'+self.source+
                         bytes((self.cut, self.bits, self.digest_bytes))).digest()
        object.__setattr__(self, 'context', context)
        defaults = [self.hash(b'Z')]
        for level in range(1, self.cut+1):
            defaults.append(self.branch(level, defaults[-1], defaults[-1]))
        object.__setattr__(self, 'empty', tuple(defaults))

    @property
    def capacity(self):
        return 1 << self.cut

    @property
    def limit(self):
        return (1 << self.bits)-1

    def uint(self, value):
        assert natural(value) and value <= self.limit
        return value.to_bytes((self.bits+7)//8, 'big')

    def valid_hash(self, value):
        return type(value) is bytes and len(value) == self.digest_bytes

    def hash(self, body, work=None):
        assert type(body) is bytes
        data = self.context+body
        if work is not None:
            work['hash_calls'] += 1
            work['hash_input_bytes'] += len(data)
        return shake_256(data).digest(self.digest_bytes)

    def leaf(self, slot, ordinal, payload, work=None):
        assert type(payload) is bytes
        return self.hash(b'V'+self.uint(slot)+self.uint(ordinal)+
                         len(payload).to_bytes(8, 'big')+payload, work)

    def branch(self, level, left, right, work=None):
        assert natural(level) and 1 <= level <= self.cut
        assert self.valid_hash(left) and self.valid_hash(right)
        return self.hash(b'N'+bytes((level,))+left+right, work)


@dataclass(frozen=True)
class Path:
    profile: bytes
    slot: int
    old: bytes
    siblings: tuple


@dataclass(frozen=True)
class Opening:
    profile: bytes
    slot: int
    ordinal: int
    payload: bytes
    siblings: tuple


def fold(profile, slot, leaf, siblings, work=None):
    assert natural(slot) and slot <= profile.limit
    assert profile.valid_hash(leaf) and type(siblings) is tuple
    assert len(siblings) == profile.cut
    current = leaf
    for level, sibling in enumerate(siblings, 1):
        assert profile.valid_hash(sibling)
        current = (profile.branch(level, sibling, current, work) if slot >> (level-1) & 1
                   else profile.branch(level, current, sibling, work))
    return current


@dataclass(frozen=True)
class Node:
    digest: bytes
    left: object = None
    right: object = None
    value: object = None


class Provider:
    def __init__(self, profile):
        self.profile, self.rows, self.slots = profile, 0, 0
        self.roots, self.work = [], Counter()

    def path(self, slot):
        p = self.profile
        assert natural(slot) and slot <= self.slots and slot < p.limit
        block = slot >> p.cut
        node = self.roots[block] if block < len(self.roots) else None
        siblings = []
        for level in range(p.cut, 0, -1):
            right = slot >> (level-1) & 1
            sibling = None if node is None else (node.left if right else node.right)
            siblings.append(p.empty[level-1] if sibling is None else sibling.digest)
            node = None if node is None else (node.right if right else node.left)
        return Path(p.context, slot, p.empty[0] if node is None else node.digest,
                    tuple(reversed(siblings))), node

    def open(self, slot):
        assert natural(slot) and slot < self.slots
        path, leaf = self.path(slot)
        assert leaf is not None and leaf.value is not None
        ordinal, payload = leaf.value
        return Opening(path.profile, slot, ordinal, payload, path.siblings)

    def assign(self, slot, payload):
        p = self.profile
        assert self.rows < p.limit and type(payload) is bytes
        path, _ = self.path(slot)
        if slot == self.slots:
            assert path.old == p.empty[0]
        block, ordinal = slot >> p.cut, self.rows
        old_root = self.roots[block] if block < len(self.roots) else None

        def write(node, level):
            if level == 0:
                return Node(p.leaf(slot, ordinal, payload, self.work), value=(ordinal, payload))
            left, right = (None, None) if node is None else (node.left, node.right)
            if slot >> (level-1) & 1:
                right = write(right, level-1)
            else:
                left = write(left, level-1)
            digest = p.branch(level, p.empty[level-1] if left is None else left.digest,
                              p.empty[level-1] if right is None else right.digest, self.work)
            return Node(digest, left, right)

        root = write(old_root, p.cut)
        if block == len(self.roots):
            self.roots.append(root)
        else:
            self.roots[block] = root
        self.rows += 1
        self.slots += int(slot == self.slots)
        self.work['assignments'] += 1
        return path

    def accounting(self):
        nodes = leaves = payload_bytes = 0

        def visit(node, level):
            nonlocal nodes, leaves, payload_bytes
            if node is None:
                return
            nodes += 1
            if level == 0:
                assert node.value is not None and node.left is node.right is None
                leaves += 1
                payload_bytes += len(node.value[1])
            else:
                assert node.value is None
                visit(node.left, level-1)
                visit(node.right, level-1)

        for root in self.roots:
            visit(root, self.profile.cut)
        assert leaves == self.slots and nodes <= 2*self.slots+self.profile.cut
        assert len(self.roots) == (self.slots+self.profile.capacity-1)//self.profile.capacity
        return dict(rows=self.rows, slots=self.slots, roots=len(self.roots), current_nodes=nodes,
                    current_payloads=leaves, current_payload_bytes=payload_bytes, retained_old_nodes=0)


@dataclass(frozen=True)
class Prepared:
    owner: object = field(repr=False)
    rows: int
    slots: int
    slot: int
    block: int
    old: bytes
    new: bytes
    leaf: bytes
    fresh_block: bool


class InjectedFailure(RuntimeError):
    pass


class Auditor:
    def __init__(self, profile):
        self.profile, self.rows, self.slots = profile, 0, 0
        self.roots, self.work = [], Counter()

    def root(self, block):
        return self.roots[block] if block < len(self.roots) else self.profile.empty[-1]

    def read(self, opening):
        try:
            p = self.profile
            assert type(opening) is Opening and opening.profile == p.context
            assert natural(opening.slot) and opening.slot < self.slots
            assert natural(opening.ordinal) and opening.ordinal < self.rows
            leaf = p.leaf(opening.slot, opening.ordinal, opening.payload, self.work)
            assert fold(p, opening.slot, leaf, opening.siblings, self.work) == self.root(opening.slot >> p.cut)
            self.work['accepted_reads'] += 1
            return opening.payload
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError):
            self.work['rejected_reads'] += 1
            return None

    def prepare(self, slot, payload, path):
        p = self.profile
        assert natural(slot) and slot <= self.slots and slot < p.limit and self.rows < p.limit
        assert type(path) is Path and path.profile == p.context and type(path.slot) is int and path.slot == slot
        if slot == self.slots:
            assert path.old == p.empty[0]
        block = slot >> p.cut
        old = self.root(block)
        assert fold(p, slot, path.old, path.siblings, self.work) == old
        leaf = p.leaf(slot, self.rows, payload, self.work)
        new = fold(p, slot, leaf, path.siblings, self.work)
        return Prepared(self, self.rows, self.slots, slot, block, old, new, leaf, block == len(self.roots))

    def commit(self, plan, fail_after_root=False):
        assert type(plan) is Prepared and plan.owner is self and type(fail_after_root) is bool
        assert (plan.rows, plan.slots, plan.old) == (self.rows, self.slots, self.root(plan.block))
        installed = False
        try:
            if plan.fresh_block:
                assert plan.block == len(self.roots)
                self.roots.append(plan.new)
            else:
                self.roots[plan.block] = plan.new
            installed = True
            if fail_after_root:
                raise InjectedFailure('after the one private root was installed')
            self.rows += 1
            self.slots += int(plan.slot == self.slots)
            self.work['committed_assignments'] += 1
        except Exception:
            if installed:
                if plan.fresh_block:
                    self.roots.pop()
                else:
                    self.roots[plan.block] = plan.old
            self.rows, self.slots = plan.rows, plan.slots
            raise

    def rollback(self, plan):
        assert type(plan) is Prepared and plan.owner is self
        assert (self.rows, self.slots, self.root(plan.block)) == (
            plan.rows+1, plan.slots+int(plan.slot == plan.slots), plan.new)
        if plan.fresh_block:
            assert plan.block+1 == len(self.roots)
            self.roots.pop()
        else:
            self.roots[plan.block] = plan.old
        self.rows, self.slots = plan.rows, plan.slots
        self.work['committed_assignments'] -= 1
        self.work['rolled_back_assignments'] += 1

    def advance(self, slot, payload, path, fail_after_root=False):
        try:
            plan = self.prepare(slot, payload, path)
            self.commit(plan, fail_after_root)
            return True
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
                ValueError, OverflowError, InjectedFailure):
            self.work['rejected_assignments'] += 1
            return False

    def accounting(self):
        assert len(self.roots) == (self.slots+self.profile.capacity-1)//self.profile.capacity
        assert all(self.profile.valid_hash(root) for root in self.roots)
        return dict(rows=self.rows, slots=self.slots, current_roots=len(self.roots),
                    default_digests=len(self.profile.empty), historical_roots=0, retained_payloads=0)
