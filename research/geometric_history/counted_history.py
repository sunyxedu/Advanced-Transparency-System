"""Hashed counted-row history relations and hybrid dispatch, finite reference.

Snapshots are REBUILT, not incrementally updated. The early branch uses a
simple original-root map as a relation stand-in, not the packed net backend.
Certificate validation is an explicit external callback. No production/PQ,
quorum, space-complexity, update-latency or crash-recovery claim is made here.
"""

from bisect import bisect_left
from dataclasses import dataclass, replace
from hashlib import sha256

from .check_publication_anchors import PublicationAnchors, digest, split


def require(condition, message):
    if not condition:
        raise ValueError(message)


def key_for(label):
    return int.from_bytes(sha256(b'label-v1' + len(label).to_bytes(8, 'big') + label).digest(), 'big')


def labels_for(raw):
    """A pinned example mapper on arbitrary bytes, including zero-label records."""
    return raw.partition(b'|')[0].split(b',') if raw.partition(b'|')[0] else []


def empty_head(context, key):
    return digest(context, 'empty-counted-chain', key)


def chain(context, key, count, previous, position, raw, value):
    return digest(context, 'counted-chain', key, count, previous, position, raw, value)


@dataclass(frozen=True)
class Row:
    position: int
    kind: str
    tag: int
    key: int
    slot: int
    successor: int | None
    raw: int
    count: int
    previous: str
    head: str
    value: str

    def fields(self):
        return (self.position, self.kind, self.tag, self.key, self.slot, self.successor,
                self.raw, self.count, self.previous, self.head, self.value)


def leaf_hash(context, domain, value):
    return digest(context, domain + '-leaf', value.fields() if isinstance(value, Row) else value)


def branch_hash(context, domain, count, left, right):
    return digest(context, domain + '-branch', count, left, right)


def empty_root(context, domain):
    return digest(context, domain + '-empty')


@dataclass(frozen=True)
class Tree:
    count: int
    root: str
    value: object = None
    left: 'Tree | None' = None
    right: 'Tree | None' = None


def build_tree(context, domain, values):
    if not values:
        return Tree(0, empty_root(context, domain))
    if len(values) == 1:
        return Tree(1, leaf_hash(context, domain, values[0]), values[0])
    at = split(len(values))
    left, right = build_tree(context, domain, values[:at]), build_tree(context, domain, values[at:])
    return Tree(len(values), branch_hash(context, domain, len(values), left.root, right.root),
                None, left, right)


@dataclass(frozen=True)
class Opening:
    index: int
    value: object
    siblings: tuple[str, ...]


def open_leaf(tree, index):
    require(0 <= index < tree.count, 'opening index')
    local, node, siblings = index, tree, []
    while node.count > 1:
        if local < node.left.count:
            siblings.append(node.right.root)
            node = node.left
        else:
            siblings.append(node.left.root)
            local -= node.left.count
            node = node.right
    return Opening(index, node.value, tuple(siblings))


def verify_leaf(context, domain, root, count, opening):
    require(isinstance(opening, Opening) and 0 <= opening.index < count, 'opening shape')

    def recover(size, index, level):
        if size == 1:
            require(level == len(opening.siblings), 'extra leaf siblings')
            return leaf_hash(context, domain, opening.value)
        require(level < len(opening.siblings), 'missing leaf sibling')
        at, sibling = split(size), opening.siblings[level]
        if index < at:
            left, right = recover(at, index, level + 1), sibling
        else:
            left, right = sibling, recover(size - at, index - at, level + 1)
        return branch_hash(context, domain, size, left, right)

    require(recover(count, opening.index, 0) == root, 'leaf root mismatch')
    return opening.value


def prefix_bridge(tree, prefix_count):
    require(0 <= prefix_count <= tree.count, 'prefix size')
    proof = []

    def walk(node, start):
        if start + node.count <= prefix_count or start >= prefix_count:
            proof.append(node.root)
        else:
            walk(node.left, start)
            walk(node.right, start + node.left.count)

    walk(tree, 0)
    return tuple(proof)


def verify_prefix(context, domain, old_count, old_root, new_count, new_root, proof):
    """Canonical boundary frontier reconstructs both the old and new roots."""
    require(0 <= old_count <= new_count, 'reversed prefix')
    if new_count == 0:
        require(new_root == empty_root(context, domain), 'noncanonical empty prefix root')
    cursor, prefix = 0, []

    def walk(size, start):
        nonlocal cursor
        if start + size <= old_count or start >= old_count:
            require(cursor < len(proof), 'missing prefix frontier')
            root = proof[cursor]
            cursor += 1
            if size and start + size <= old_count:
                prefix.append((size, root))
            return root
        at = split(size)
        left, right = walk(at, start), walk(size - at, start + at)
        return branch_hash(context, domain, size, left, right)

    require(walk(new_count, 0) == new_root and cursor == len(proof), 'new prefix root/framing')
    if prefix:
        size, recovered = prefix[-1]
        for left_size, left in reversed(prefix[:-1]):
            size += left_size
            recovered = branch_hash(context, domain, size, left, recovered)
    else:
        size, recovered = 0, empty_root(context, domain)
    require(size == old_count and recovered == old_root, 'old prefix root')


@dataclass(frozen=True)
class MapStep:
    key: int
    latest: Row
    left: str
    right: str

    def root(self, context):
        return digest(context, 'latest-map', self.key, self.latest.fields(), self.left, self.right)


@dataclass(frozen=True)
class MapNode:
    step: MapStep
    left: 'MapNode | None'
    right: 'MapNode | None'


def map_root(context, node):
    return node.step.root(context) if node else digest(context, 'latest-map-empty')


def build_map(context, latest):
    ordered = sorted(latest)

    def build(keys):
        if not keys:
            return None
        middle = len(keys) // 2
        key = keys[middle]
        left, right = build(keys[:middle]), build(keys[middle + 1:])
        step = MapStep(key, latest[key], map_root(context, left), map_root(context, right))
        return MapNode(step, left, right)

    return build(ordered)


def map_proof(node, key):
    path = []
    while node:
        path.append(node.step)
        if key == node.step.key:
            break
        node = node.left if key < node.step.key else node.right
    return tuple(path)


def verify_map(context, root, key, path):
    expected, empty = root, digest(context, 'latest-map-empty')
    for at, step in enumerate(path):
        require(expected != empty and step.key >= 0 and step.root(context) == expected, 'map path')
        if key == step.key:
            require(at + 1 == len(path) and step.latest.key == key, 'map latest binding')
            return step.latest
        expected = step.left if key < step.key else step.right
    require(expected == empty, 'truncated map absence')
    return None


@dataclass(frozen=True)
class Checkpoint:
    context: str
    cut: int
    raw_count: int
    mode: str
    index_root: str
    row_root: str
    raw_root: str

    def pin(self):
        return digest(self.context, 'hybrid-checkpoint', self.cut, self.raw_count,
                      self.mode, self.index_root, self.row_root, self.raw_root)


@dataclass(frozen=True)
class Snapshot:
    checkpoint: Checkpoint
    index: MapNode | None
    rows: Tree
    raw: Tree


class ReferenceSource:
    def __init__(self, context, crossover_height):
        require(crossover_height >= 1, 'crossover height')
        self.context = digest(context, 'hybrid-policy', crossover_height)
        self.threshold = 1 << crossover_height
        self.current = {-2: Row(0, 'genesis', 0, -2, 0, None, -1, 0, '', '', '')}
        self.rows = [self.current[-2]]
        self.records, self.postings = [], {}
        self.accepted, self.anchors = {}, PublicationAnchors()
        self.early_ticks = int(len(self.rows) < self.threshold)
        self.stopped = False

    def _append_row(self, row):
        require(row.position == len(self.rows), 'nonsequential row')
        self.rows.append(row)
        self.early_ticks += int(len(self.rows) < self.threshold)

    def append(self, raw):
        require(not self.stopped and type(raw) is bytes, 'source stopped/type')
        raw_number = len(self.records)
        value = leaf_hash(self.context, 'raw', raw.hex())
        for key in [-1] + sorted({key_for(label) for label in labels_for(raw)}):
            fresh = key not in self.current
            predecessor = max(old for old in self.current if old < key)
            prior = self.current.get(key)
            slot = len(self.current) if fresh else prior.slot
            count = 1 if fresh else prior.count + 1
            previous = empty_head(self.context, key) if fresh else prior.head
            successor = self.current[predecessor].successor if fresh else prior.successor
            position = len(self.rows)
            row = Row(position, 'event', int(key >= 0), key, slot, successor, raw_number,
                      count, previous, chain(self.context, key, count, previous,
                                             position, raw_number, value), value)
            self._append_row(row)
            self.current[key] = row
            self.postings.setdefault(key, []).append(row)
            if fresh:
                repaired = replace(self.current[predecessor], position=len(self.rows),
                                   kind='repair', successor=key)
                self._append_row(repaired)
                self.current[predecessor] = repaired
        self.records.append(raw)

    def publish(self, accepted=True):
        require(not self.stopped, 'source stopped')
        latest = {key: rows[-1] for key, rows in self.postings.items() if key >= 0}
        index = build_map(self.context, latest)
        rows = build_tree(self.context, 'row', self.rows)
        raw = build_tree(self.context, 'raw', [record.hex() for record in self.records])
        cut = len(self.rows)
        mode = 'early' if cut < self.threshold else 'late'
        cp = Checkpoint(self.context, cut, len(self.records), mode,
                        map_root(self.context, index), rows.root, raw.root)
        snapshot = Snapshot(cp, index, rows, raw)
        if accepted:
            old = self.accepted.get(cut)
            require(old is None or old.checkpoint == cp, 'same-cut fork')
            self.accepted[cut] = snapshot
            if mode == 'late':
                self.anchors.publish(cut)
        return snapshot

    def select(self, old):
        require(old.cut in self.accepted and self.accepted[old.cut].checkpoint == old,
                'unpublished original checkpoint')
        cut = old.cut if old.mode == 'early' else self.anchors.select(old.cut)
        return self.accepted[cut]


@dataclass(frozen=True)
class Packet:
    anchor: Checkpoint
    row_bridge: tuple[str, ...]
    raw_bridge: tuple[str, ...]
    map_path: tuple[MapStep, ...]
    before: Opening | None
    after: Opening | None


def prove_latest(source, old, key):
    anchor = source.select(old)
    history = source.postings.get(key, [])
    # Private chronological array, bounded to this anchor; scalar reference only.
    anchor_count = bisect_left([row.position for row in history], anchor.checkpoint.cut)
    count = bisect_left([row.position for row in history], old.cut, 0, anchor_count)
    before = open_leaf(anchor.rows, history[count - 1].position) if count else None
    after = open_leaf(anchor.rows, history[count].position) if count < anchor_count else None
    return Packet(anchor.checkpoint, prefix_bridge(anchor.rows, old.cut),
                  prefix_bridge(anchor.raw, old.raw_count), map_proof(anchor.index, key), before, after)


def event_row(context, anchor, key, opening, old=None):
    row = verify_leaf(context, 'row', anchor.row_root, anchor.cut, opening)
    require(isinstance(row, Row) and row.kind == 'event' and row.tag == 1 and row.key == key,
            'expected application Event, not repair/marker')
    require(row.position == opening.index and 0 <= row.raw < anchor.raw_count and row.count >= 1,
            'Event coordinates')
    require(row.head == chain(context, key, row.count, row.previous,
                              row.position, row.raw, row.value), 'Event chain encoding')
    if old is not None:
        require(row.position < old.cut and row.raw < old.raw_count, 'Event beyond original prefix')
    return row


def verify_latest(old, expected_pin, key, crossover_height, packet, verify_certificate):
    require(old.pin() == expected_pin and key >= 0 and old.cut >= 1, 'original pin/key')
    threshold = 1 << crossover_height
    expected_mode = 'early' if old.cut < threshold else 'late'
    require(old.mode == expected_mode, 'original mode')
    anchor = packet.anchor
    require(anchor.context == old.context, 'anchor context')
    if old.mode == 'early':
        require(anchor == old, 'early query needs original root')
    else:
        require(anchor.mode == 'late' and old.cut <= anchor.cut < 2 * old.cut,
                'late anchor age/mode')
        # If the anchor is exactly the trusted original, no duplicate certificate.
        if anchor != old:
            require(verify_certificate(anchor), 'unissued anchor certificate')
    verify_prefix(old.context, 'row', old.cut, old.row_root,
                  anchor.cut, anchor.row_root, packet.row_bridge)
    verify_prefix(old.context, 'raw', old.raw_count, old.raw_root,
                  anchor.raw_count, anchor.raw_root, packet.raw_bridge)
    latest = verify_map(old.context, anchor.index_root, key, packet.map_path)
    if latest is None:
        require(packet.before is None and packet.after is None, 'rows for absent key')
        return None
    require(latest.kind == 'event' and latest.tag == 1 and latest.key == key
            and latest.count >= 1 and latest.position < anchor.cut, 'map Event')
    if packet.before is None:
        require(packet.after is not None, 'missing first Event')
        after = event_row(old.context, anchor, key, packet.after)
        require(after.count == 1 and after.position >= old.cut and after.raw >= old.raw_count,
                'invalid historical absence boundary')
        return None
    before = event_row(old.context, anchor, key, packet.before, old)
    require(before.count <= latest.count, 'count above map maximum')
    if before.count == latest.count:
        require(before == latest and packet.after is None, 'last Event binding')
    else:
        require(packet.after is not None, 'missing adjacent Event')
        after = event_row(old.context, anchor, key, packet.after)
        require(after.count == before.count + 1 and after.position >= old.cut
                and after.raw >= old.raw_count, 'nonadjacent historical boundary')
    return before


@dataclass(frozen=True)
class Returned:
    position: int
    raw: int
    payload: bytes


@dataclass(frozen=True)
class RangePacket:
    latest: Packet
    lower: Opening | None
    upper: Opening | None
    successor: Opening | None
    records: tuple[Returned, ...]


def prove_range(source, old, key, start, stop):
    require(0 <= start <= stop <= old.raw_count, 'raw interval')
    packet = prove_latest(source, old, key)
    anchor = source.accepted[packet.anchor.cut]
    history = source.postings.get(key, [])
    count = bisect_left([row.position for row in history], old.cut)
    raw_ordinals = [row.raw for row in history[:count]]
    lower, upper = bisect_left(raw_ordinals, start), bisect_left(raw_ordinals, stop)
    lo = open_leaf(anchor.rows, history[lower - 1].position) if lower else None
    hi = open_leaf(anchor.rows, history[upper - 1].position) if upper else None
    after = open_leaf(anchor.rows, history[upper].position) if upper < count else None
    records = tuple(Returned(row.position, row.raw, source.records[row.raw]) for row in history[lower:upper])
    return RangePacket(packet, lo, hi, after, records)


def verify_range(old, pin, key, height, start, stop, proof, verify_certificate):
    require(0 <= start <= stop <= old.raw_count, 'raw interval')
    latest = verify_latest(old, pin, key, height, proof.latest, verify_certificate)
    if latest is None:
        require(proof.lower is None and proof.upper is None and proof.successor is None
                and not proof.records, 'range for old absent key')
        return ()
    anchor = proof.latest.anchor
    lower = event_row(old.context, anchor, key, proof.lower, old) if proof.lower else None
    upper = event_row(old.context, anchor, key, proof.upper, old) if proof.upper else None
    lo, hi = lower.count if lower else 0, upper.count if upper else 0
    require(0 <= lo <= hi <= latest.count, 'range counts')
    require(lower is None or lower.raw < start, 'lower raw boundary')
    require(upper is None or upper.raw < stop, 'upper raw boundary')
    if hi == latest.count:
        require(upper == latest and proof.successor is None, 'range last binding')
    else:
        require(proof.successor is not None, 'missing range successor')
        successor = event_row(old.context, anchor, key, proof.successor, old)
        require(successor.count == hi + 1 and successor.raw >= stop, 'range successor boundary')
    require(len(proof.records) == hi - lo, 'range output count')
    head = lower.head if lower else empty_head(old.context, key)
    previous_position = lower.position if lower else -1
    previous_raw = lower.raw if lower else -1
    for offset, record in enumerate(proof.records, lo + 1):
        require(previous_position < record.position < old.cut
                and start <= record.raw < stop and previous_raw < record.raw, 'range order/bounds')
        value = leaf_hash(old.context, 'raw', record.payload.hex())
        head = chain(old.context, key, offset, head, record.position, record.raw, value)
        previous_position, previous_raw = record.position, record.raw
    require(head == (upper.head if upper else empty_head(old.context, key)), 'range chain mismatch')
    if proof.records:
        require(proof.records[-1].position == upper.position and proof.records[-1].raw == upper.raw,
                'range upper descriptor')
    return proof.records
