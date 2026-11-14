"""Complete historical queries from certified mass-band anchors.

Certificate verification is supplied by the caller. A full-witness callback
has linear replay costs; this module does not turn it into a succinct proof.
Private AVL nodes/postings are producer advice, checked by the public proofs.
"""

from bisect import bisect_left
from dataclasses import dataclass

from .batch_openings import net_open, net_read
from .certified_mass import State, check_step, verify_cover
from .counted_history import Returned, require, split, verify_prefix
from .semantic_batches import History, public, verify_history


@dataclass(frozen=True)
class KeyNode:
    key: int
    slot: int
    left: object
    right: object
    height: int


def height(node):
    return node.height if node is not None else 0


def node(key, slot, left=None, right=None):
    return KeyNode(key, slot, left, right, 1 + max(height(left), height(right)))


def left_rotation(root):
    child = root.right
    return node(child.key, child.slot, node(root.key, root.slot, root.left, child.left), child.right)


def right_rotation(root):
    child = root.left
    return node(child.key, child.slot, child.left, node(root.key, root.slot, child.right, root.right))


def insert(root, key, slot):
    if root is None:
        return node(key, slot)
    require(key != root.key, 'duplicate private key')
    left, right = root.left, root.right
    if key < root.key:
        left = insert(left, key, slot)
    else:
        right = insert(right, key, slot)
    if height(left) - height(right) > 1:
        if height(left.left) < height(left.right):
            left = left_rotation(left)
        return right_rotation(node(root.key, root.slot, left, right))
    if height(right) - height(left) > 1:
        if height(right.right) < height(right.left):
            right = right_rotation(right)
        return left_rotation(node(root.key, root.slot, left, right))
    return node(root.key, root.slot, left, right)


def predecessor(root, key):
    answer = None
    while root is not None:
        if root.key <= key:
            answer, root = root, root.right
        else:
            root = root.left
    require(answer is not None, 'missing private predecessor')
    return answer


class PrivateIndex:
    def __init__(self):
        self.root, self.slots, self.postings = node(-2, 0), 1, {}

    def extend(self, rows):
        for row in rows:
            if row.kind != 'event':
                continue
            if row.slot == self.slots:
                self.root = insert(self.root, row.key, row.slot)
                self.slots += 1
            if row.key >= 0:
                self.postings.setdefault(row.key, []).append(row)


@dataclass(frozen=True)
class Anchor:
    publication: int
    state: State
    net: object
    keys: KeyNode


class Anchors:
    def __init__(self, arena, archive, net, keys, name='certified-query'):
        self.arena, self.archive, self.name = arena, archive, name
        self.bands, self.last_publication = {}, -1
        self.install(0, net, keys)

    def install(self, publication, net, keys):
        # Archive publication happens only after its final certificate passes.
        require(type(publication) is int and self.last_publication < publication
                < len(self.archive.states), 'anchor not a new completed publication')
        state = self.archive.states[publication]
        require(public(net) == state.checkpoint.net and net.handle in self.arena.objects,
                'anchor snapshot unavailable')
        band = state.mass.bit_length() - 1
        before = self.arena.potential()
        self.arena.root(self.name + '/' + str(band), net.handle)
        self.bands[band] = Anchor(publication, state, net, keys)
        self.last_publication = publication
        self.arena.collect(self.arena.potential() - before)

    def select(self, old):
        band = old.mass.bit_length() - 1
        require(band in self.bands, 'missing completed anchor band')
        anchor = self.bands[band]
        require(old.mass <= anchor.state.mass < 2 * old.mass, 'anchor age')
        return anchor


def chronicle_bridge(chronicle, old_count, new_count):
    require(type(old_count) is int and type(new_count) is int
            and 0 <= old_count <= new_count <= len(chronicle.values), 'bridge source range')
    out = []

    def walk(start, size):
        if start + size <= old_count or start >= old_count:
            out.append(chronicle.subtree(start, size) if size else chronicle.root(0))
        else:
            cut = split(size)
            walk(start, cut)
            walk(start + cut, size - cut)

    walk(0, new_count)
    return tuple(out)


def history_from_anchor(arena, data, index, anchor, key, start, stop):
    cp = anchor.state.checkpoint
    require(type(key) is int and key >= 0 and 0 <= start <= stop <= cp.raw_count, 'query scope')
    owner = predecessor(anchor.keys, key)
    net = net_open(arena, anchor.net, (owner.slot,))
    positions, _ = net_read(cp.net, (owner.slot,), net)
    latest = data.rows.values[positions[0]]
    require(latest.key == owner.key, 'private key/slot mismatch')
    lower = upper = successor = None
    returned = ()
    if owner.key == key:
        postings = index.postings[key]
        count = latest.count
        require(1 <= count <= len(postings), 'private postings count')
        # Bound BOTH searches by the authenticated count. Future postings are
        # never scanned, sliced into a temporary prefix or used as boundaries.
        low = bisect_left(postings, start, 0, count, key=lambda row: row.raw)
        high = bisect_left(postings, stop, 0, count, key=lambda row: row.raw)
        lower = postings[low - 1].position if low else None
        upper = postings[high - 1].position if high else None
        successor = postings[high].position if high < count else None
        returned = tuple(Returned(postings[i].position, postings[i].raw,
                                  bytes.fromhex(data.raw.values[postings[i].raw]))
                         for i in range(low, high))
    indices = tuple(sorted({latest.position} | {p for p in (lower, upper, successor)
                                               if p is not None}))
    rows = data.rows.opening(cp.net.cut, indices)
    return History(owner.slot, net, rows, lower, upper, successor, returned)


@dataclass(frozen=True)
class Query:
    old: State
    anchor: State
    old_cover: tuple
    anchor_cover: tuple | None
    raw_bridge: tuple
    row_bridge: tuple
    history: History


def make_query(anchors, data, index, publication, key, start, stop):
    archive = anchors.archive
    require(type(publication) is int and 0 <= publication < len(archive.states), 'old publication')
    old = archive.states[publication]
    require(0 <= start <= stop <= old.checkpoint.raw_count, 'old query range')
    anchor = anchors.select(old)
    a, b = old.checkpoint, anchor.state.checkpoint
    return Query(old, anchor.state, archive.cover(publication),
                 None if old == anchor.state else archive.cover(anchor.publication),
                 chronicle_bridge(data.raw, a.raw_count, b.raw_count),
                 chronicle_bridge(data.rows, a.net.cut, b.net.cut),
                 history_from_anchor(anchors.arena, data, index, anchor, key, start, stop))


def verify_query(genesis, pinned, key, start, stop, packet, check):
    require(type(packet) is Query and type(packet.old) is State and type(packet.anchor) is State,
            'historical query shape')
    old, anchor = packet.old, packet.anchor
    require(old.pin() == pinned, 'original checkpoint pin')
    require(type(key) is int and key >= 0 and type(start) is int and type(stop) is int
            and 0 <= start <= stop <= old.checkpoint.raw_count, 'original range')
    check_step(old, anchor)
    pieces = verify_cover(genesis, old, packet.old_cover, check)
    if anchor == old:
        require(packet.anchor_cover is None, 'duplicate original cover')
    else:
        pieces += verify_cover(genesis, anchor, packet.anchor_cover, check)
    require(old.mass.bit_length() == anchor.mass.bit_length()
            and old.mass <= anchor.mass < 2 * old.mass, 'uncertified anchor age')
    a, b = old.checkpoint, anchor.checkpoint
    for domain, first, last, first_root, last_root, proof in (
            ('raw', a.raw_count, b.raw_count, a.raw_root, b.raw_root, packet.raw_bridge),
            ('row', a.net.cut, b.net.cut, a.row_root, b.row_root, packet.row_bridge)):
        require(type(proof) is tuple and len(proof) <= 2 * max(1, last.bit_length())
                and all(type(x) is str and len(x) == 64 for x in proof), 'prefix framing')
        verify_prefix(a.context, domain, first, first_root, last, last_root, proof)
    _, returned = verify_history(b, key, start, stop, packet.history)
    return returned, pieces
