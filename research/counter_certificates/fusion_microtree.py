"""Bounded local fusion tree with immutable routing-body snapshots.

Full keys remain private/current or are supplied by an authenticated field
reader. Snapshots contain packed local references and PT fusion controls.
This is an exact word-RAM emulator, not a native performance implementation.
"""

from collections import Counter
from dataclasses import dataclass

from check_dynamic_bit_compression import low_mask, lsb
from check_dynamic_fusion_node import Controls, Invalid, Node, NodeProfile


@dataclass(frozen=True)
class MicroProfile:
    fusion: NodeProfile
    capacity: int
    pool: int
    lane: int
    minimum: int
    depth_limit: int

    @classmethod
    def make(cls, word_bits, arity, capacity):
        assert capacity > 0
        fusion = NodeProfile.make(word_bits, arity)
        pool = 4+16*((capacity+arity-1)//arity)
        lane = 1 << max(capacity, pool).bit_length().bit_length()
        assert arity*lane <= word_bits
        minimum = max(2, arity//4)
        mass, depth = 1, 2
        while mass < capacity:
            mass *= minimum
            depth += 1
        return cls(fusion, capacity, pool, lane, minimum, depth)

    @property
    def word_bytes(self):
        return self.fusion.word.w//8

    @property
    def body_bytes(self):
        return (2+15*self.pool)*self.word_bytes

    def get(self, word, slot):
        return (word >> (slot*self.lane)) & low_mask(self.lane)

    def put(self, word, slot, value):
        assert 0 <= value <= max(self.capacity, self.pool)
        offset = slot*self.lane
        return (word & ~(low_mask(self.lane) << offset)) | (value << offset)


def floor_rank(control, key, fetch_key):
    """One full-key read; rank conventions match the existing PT adapter."""
    if not control.count:
        return -1
    row = control.match(key)
    y = fetch_key(control.slot(row))
    if not 0 <= y <= control.p.word.mask:
        raise Invalid('field key')
    if y != key:
        low = low_mask((key ^ y).bit_length()-1)
        row = control.match(key & ~low)-1 if key < y else control.match(key | low)
    return row


class LocalNode:
    def __init__(self, profile, identity, leaf):
        self.p, self.identity, self.leaf = profile, identity, leaf
        self.control = Node(profile.fusion)
        self.refs = self.children = self.previous = self.next = 0
        self.parent = self.parent_slot = 0

    def words(self):
        return ((1 if self.leaf else 2), *self.control.words(),
                self.refs, self.children, self.previous, self.next)


class MicroTree:
    def __init__(self, profile):
        self.p = profile
        self.nodes = [None]*(profile.pool+1)
        self.free = list(range(profile.pool, 0, -1))
        self.count = 0
        self.events = Counter()
        self.root = self._allocate(True).identity

    def make_node(self, identity, leaf):
        return LocalNode(self.p, identity, leaf)

    def make_control(self):
        return Node(self.p.fusion)

    def _allocate(self, leaf):
        assert self.free, 'fixed routing pool exhausted'
        identity = self.free.pop()
        node = self.make_node(identity, leaf)
        self.nodes[identity] = node
        self.events['allocated_nodes'] += 1
        self.events['initialized_key_slots'] += self.p.fusion.word.k
        self.events['peak_live_nodes'] = max(self.events['peak_live_nodes'],
                                             self.p.pool-len(self.free))
        return node

    def _release(self, node):
        self.nodes[node.identity] = None
        self.free.append(node.identity)
        self.events['released_nodes'] += 1

    def _insert_entry(self, node, key, field, child):
        slot = lsb(low_mask(self.p.fusion.word.k) ^ node.control.used)
        assert node.control.insert(key, slot)
        node.refs = self.p.put(node.refs, slot, field)
        node.children = self.p.put(node.children, slot, child)
        if child:
            descendant = self.nodes[child]
            descendant.parent, descendant.parent_slot = node.identity, slot
        self.events['fusion_insertions'] += 1

    def _remove_entry(self, node, key):
        slot = node.control.slot(node.control.match(key))
        assert node.control.keys[slot] == key
        child = self.p.get(node.children, slot)
        assert node.control.delete(key)
        node.refs = self.p.put(node.refs, slot, 0)
        node.children = self.p.put(node.children, slot, 0)
        if child:
            self.nodes[child].parent = self.nodes[child].parent_slot = 0
        self.events['fusion_deletions'] += 1

    def _items(self, node):
        result = []
        for rank in range(node.control.count):
            slot = node.control.slot(rank)
            result.append((node.control.keys[slot], self.p.get(node.refs, slot),
                           self.p.get(node.children, slot)))
        self.events['enumerated_entries'] += len(result)
        return result

    def _rebuild(self, node, items):
        node.control = self.make_control()
        node.refs = node.children = 0
        self.events['initialized_key_slots'] += self.p.fusion.word.k
        self.events['rebuilt_entries'] += len(items)
        for key, field, child in items:
            self._insert_entry(node, key, field, child)

    def _minimum(self, node):
        slot = node.control.slot(0)
        return node.control.keys[slot], self.p.get(node.refs, slot)

    def _refresh(self, parent, child):
        slot = child.parent_slot
        assert self.p.get(parent.children, slot) == child.identity
        old_key = parent.control.keys[slot]
        key, field = self._minimum(child)
        if old_key != key:
            self._remove_entry(parent, old_key)
            self._insert_entry(parent, key, field, child.identity)
            self.events['minimum_key_changes'] += 1
        else:
            parent.refs = self.p.put(parent.refs, slot, field)
        self.events['minimum_refreshes'] += 1

    def _leaf(self, key):
        node = self.nodes[self.root]
        depth = 1
        while not node.leaf:
            row = floor_rank(node.control, key, node.control.keys.__getitem__)
            slot = node.control.slot(max(0, row))
            node = self.nodes[self.p.get(node.children, slot)]
            depth += 1
        assert depth <= self.p.depth_limit
        self.events['max_depth'] = max(self.events['max_depth'], depth)
        return node

    def find(self, key):
        node = self._leaf(key)
        if not node.control.count:
            return None
        slot = node.control.slot(node.control.match(key))
        return self.p.get(node.refs, slot) if node.control.keys[slot] == key else None

    def _add(self, node, key, field, child):
        if node.control.count < self.p.fusion.word.k:
            self._insert_entry(node, key, field, child)
            return None
        rank = floor_rank(node.control, key, node.control.keys.__getitem__)+1
        items = self._items(node)
        items.insert(rank, (key, field, child))
        right = self._allocate(node.leaf)
        split = len(items)//2
        self._rebuild(node, items[:split])
        self._rebuild(right, items[split:])
        if node.leaf:
            right.previous, right.next = node.identity, node.next
            if node.next:
                self.nodes[node.next].previous = right.identity
            node.next = right.identity
        self.events['splits'] += 1
        return right

    def insert(self, key, field):
        assert 0 <= key <= self.p.fusion.word.mask and 0 <= field < self.p.capacity
        node = self._leaf(key)
        if node.control.count:
            slot = node.control.slot(node.control.match(key))
            if node.control.keys[slot] == key:
                return False
        assert self.count < self.p.capacity
        right = self._add(node, key, field, 0)
        self.count += 1
        while node.parent:
            parent = self.nodes[node.parent]
            self._refresh(parent, node)
            right = self._add(parent, *self._minimum(right), right.identity) if right else None
            node = parent
        if right:
            root = self._allocate(False)
            self._insert_entry(root, *self._minimum(node), node.identity)
            self._insert_entry(root, *self._minimum(right), right.identity)
            self.root = root.identity
            self.events['root_growths'] += 1
        self.events['insertions'] += 1
        return True

    def delete(self, key):
        assert 0 <= key <= self.p.fusion.word.mask
        node = self._leaf(key)
        if not node.control.count:
            return False
        slot = node.control.slot(node.control.match(key))
        if node.control.keys[slot] != key:
            return False
        self._remove_entry(node, key)
        self.count -= 1
        while node.parent:
            parent = self.nodes[node.parent]
            if node.control.count < self.p.minimum:
                old_key = parent.control.keys[node.parent_slot]
                row = floor_rank(parent.control, old_key, parent.control.keys.__getitem__)
                neighbor_row = row-1 if row else row+1
                neighbor_slot = parent.control.slot(neighbor_row)
                neighbor = self.nodes[self.p.get(parent.children, neighbor_slot)]
                left, right = (neighbor, node) if row else (node, neighbor)
                items = self._items(left)+self._items(right)
                if neighbor.control.count <= self.p.fusion.word.k//2:
                    old_right = parent.control.keys[right.parent_slot]
                    self._remove_entry(parent, old_right)
                    self._rebuild(left, items)
                    if left.leaf:
                        left.next = right.next
                        if right.next:
                            self.nodes[right.next].previous = left.identity
                    self._release(right)
                    self._refresh(parent, left)
                    self.events['merges'] += 1
                else:
                    split = len(items)//2
                    self._rebuild(left, items[:split])
                    self._rebuild(right, items[split:])
                    self._refresh(parent, left)
                    self._refresh(parent, right)
                    self.events['redistributions'] += 1
            else:
                self._refresh(parent, node)
            node = parent
        root = self.nodes[self.root]
        if not root.leaf and root.control.count == 1:
            child = self.nodes[self.p.get(root.children, root.control.slot(0))]
            child.parent = child.parent_slot = 0
            self.root = child.identity
            self._release(root)
            self.events['root_contractions'] += 1
        self.events['deletions'] += 1
        return True

    def capture(self):
        words = [self.root, self.count]
        for node in self.nodes[1:]:
            words.extend(node.words() if node else (0,)*15)
        assert len(words) == 2+15*self.p.pool
        assert all(0 <= x <= self.p.fusion.word.mask for x in words)
        body = b''.join(x.to_bytes(self.p.word_bytes, 'big') for x in words)
        assert len(body) == self.p.body_bytes
        self.events['captured_words'] += len(words)
        return body


class View:
    """Read-only fixed-body interpreter; no current KEY arrays are consulted."""

    def __init__(self, profile, body):
        self.p, self.body = profile, body
        if type(body) is not bytes or len(body) != profile.body_bytes:
            raise Invalid('routing body length')
        self.root, self.count = self.words(0, 2)
        if not 1 <= self.root <= profile.pool or self.count > profile.capacity:
            raise Invalid('routing root/count')

    def words(self, start, count):
        width = self.p.word_bytes
        return tuple(int.from_bytes(self.body[i*width:(i+1)*width], 'big')
                     for i in range(start, start+count))

    def node(self, identity):
        p = self.p
        if not 1 <= identity <= p.pool:
            raise Invalid('local node reference')
        words = self.words(2+15*(identity-1), 15)
        kind, refs, children, previous, after = words[0], *words[11:]
        control = Controls.from_words(p.fusion, words[1:11])
        if (kind not in (1, 2) or previous > p.pool or after > p.pool
                or refs >> (p.lane*p.fusion.word.k)
                or children >> (p.lane*p.fusion.word.k)
                or (kind == 1 and children) or (kind == 2 and (previous or after))):
            raise Invalid('local node format')
        return kind, control, refs, children, previous, after

    def query(self, key, fetch):
        if type(key) is not int or not 0 <= key <= self.p.fusion.word.mask:
            raise Invalid('query key')
        cache = {}

        def field(identity):
            if not 0 <= identity < self.p.capacity:
                raise Invalid('physical field reference')
            if identity not in cache:
                if len(cache) == self.p.depth_limit+3:
                    raise Invalid('field-read limit')
                value = fetch(identity)
                if (type(value) is not tuple or len(value) != 2
                        or type(value[0]) is not int
                        or not 0 <= value[0] <= self.p.fusion.word.mask):
                    raise Invalid('selected field')
                cache[identity] = value
            return cache[identity]

        identity = self.root
        for _ in range(self.p.depth_limit):
            kind, control, refs, children, _, after = self.node(identity)
            if not control.count:
                if identity != self.root or kind != 1 or self.count:
                    raise Invalid('empty routing node')
                return None, None
            rank = floor_rank(control, key,
                              lambda slot: field(self.p.get(refs, slot))[0])
            if rank < 0:
                return None, field(self.p.get(refs, control.slot(0)))
            slot = control.slot(rank)
            if kind == 2:
                identity = self.p.get(children, slot)
                continue
            lower = field(self.p.get(refs, slot))
            if lower[0] == key:
                return lower, None
            if rank+1 < control.count:
                upper = field(self.p.get(refs, control.slot(rank+1)))
            elif after:
                next_kind, next_control, next_refs, _, _, _ = self.node(after)
                if next_kind != 1 or not next_control.count:
                    raise Invalid('next leaf')
                upper = field(self.p.get(next_refs, next_control.slot(0)))
            else:
                upper = None
            return lower, upper
        raise Invalid('routing depth')
