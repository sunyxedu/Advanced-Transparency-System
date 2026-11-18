"""Recover chronological insertion gaps with one sorted directory scan per batch."""

from dataclasses import dataclass
from heapq import merge

from fusion_microtree import MicroProfile, MicroTree, floor_rank
from live_row_bitmap import require


def radix_order(keys, width, digit_bits):
    require(type(digit_bits) is int and 0 < digit_bits <= width and
            all(type(key) is int and 0 <= key < 1 << width for key in keys), "radix input")
    order = list(range(len(keys)))
    if len(order) < 2:
        return order
    for shift in range(0, width, digit_bits):
        radix = 1 << min(digit_bits, width-shift)
        mask = radix-1
        starts = [0]*radix
        for key in keys:
            starts[(key >> shift) & mask] += 1
        prefix = 0
        for i, count in enumerate(starts):
            starts[i], prefix = prefix, prefix+count
        output = [0]*len(order)
        for i in order:
            digit = (keys[i] >> shift) & mask
            output[starts[digit]] = i
            starts[digit] += 1
        order = output
    return order


@dataclass(frozen=True)
class Hint:
    slot: int
    fresh: bool
    pred: int | None = None
    succ: int | None = None


class Bucket:
    def __init__(self, profile, pairs=()):
        self.tree = MicroTree(profile)
        self.entries = []
        self.minimum = None
        for pair in pairs:
            self.add(pair)

    def add(self, pair):
        key, slot = pair
        require(self.tree.insert(key, len(self.entries)), "duplicate dictionary key")
        self.entries.append((key, slot))
        if self.minimum is None or key < self.minimum[0]:
            self.minimum = pair

    def field(self, leaf, rank):
        local = self.tree.p.get(leaf.refs, leaf.control.slot(rank))
        return self.entries[local]

    def neighbors(self, key, next_bucket):
        leaf = self.tree._leaf(key)
        rank = floor_rank(leaf.control, key, leaf.control.keys.__getitem__)
        lower = self.field(leaf, rank) if rank >= 0 else None
        if lower and lower[0] == key:
            return lower[1], None, None
        if rank+1 < leaf.control.count:
            upper = self.field(leaf, rank+1)
        elif leaf.next:
            upper = self.field(self.tree.nodes[leaf.next], 0)
        else:
            upper = next_bucket
        return None, lower[1] if lower else None, upper[1] if upper else None

    def ordered(self):
        leaf = self.tree._leaf(0)
        while True:
            for rank in range(leaf.control.count):
                yield self.field(leaf, rank)
            if not leaf.next:
                return
            leaf = self.tree.nodes[leaf.next]


class EpochLocator:
    def __init__(self, width, block_size, digit_bits):
        require(type(block_size) is int and block_size >= 2, "bucket size")
        require(type(width) is int and width >= 256 and width & (width-1) == 0, "fusion word")
        require(type(digit_bits) is int and 0 < digit_bits <= width, "radix digits")
        self.width, self.block_size, self.digit_bits = width, block_size, digit_bits
        arity = 1 << ((width.bit_length()-1)//4)
        self.profile = MicroProfile.make(width, arity, 2*block_size)
        self.buckets = [Bucket(self.profile)]
        self.next_slot = 1
        self.directory_visits = self.local_queries = self.rebuilt_keys = 0

    def _update(self, bucket, additions):
        size = len(bucket.entries)+len(additions)
        if size <= 2*self.block_size:
            for pair in additions:
                bucket.add(pair)
            return [bucket]
        pairs = list(merge(bucket.ordered(), additions))
        target = 3*self.block_size//2
        groups = (size+target-1)//target
        self.rebuilt_keys += size
        return [Bucket(self.profile, pairs[i*size//groups:(i+1)*size//groups]) for i in range(groups)]

    def prepare(self, keys):
        ordered = radix_order(keys, self.width, self.digit_bits)
        groups = [0]*len(keys)
        distinct, first = [], []
        for pos in ordered:
            key = keys[pos]
            if not distinct or key != distinct[-1]:
                distinct.append(key)
                first.append(pos)
            groups[pos] = len(distinct)-1

        # Each run of fresh keys between the same two old keys has its own linked list.
        anchors, owners = [], []
        left, right = [-1]*len(distinct), [-1]*len(distinct)
        owner = 0
        self.directory_visits += len(self.buckets)
        for j, key in enumerate(distinct):
            while owner+1 < len(self.buckets) and self.buckets[owner+1].minimum[0] <= key:
                owner += 1
            successor = self.buckets[owner+1].minimum if owner+1 < len(self.buckets) else None
            anchor = self.buckets[owner].neighbors(key, successor)
            if j and anchor[0] is None and anchor == anchors[-1]:
                left[j], right[j-1] = j-1, j
            anchors.append(anchor)
            owners.append(owner)
        self.local_queries += len(distinct)

        slots = [anchor[0] for anchor in anchors]
        for pos, group in enumerate(groups):
            if pos == first[group] and slots[group] is None:
                slots[group] = self.next_slot
                self.next_slot += 1
        hints = [Hint(slots[group], False) for group in groups]
        for pos in reversed(range(len(keys))):
            j = groups[pos]
            if pos != first[j] or anchors[j][0] is not None:
                continue
            l, r = left[j], right[j]
            pred = slots[l] if l >= 0 else anchors[j][1]
            succ = slots[r] if r >= 0 else anchors[j][2]
            hints[pos] = Hint(slots[j], True, pred, succ)
            if l >= 0:
                right[l] = r
            if r >= 0:
                left[r] = l

        additions = [[] for _ in self.buckets]
        for j, key in enumerate(distinct):
            if anchors[j][0] is None:
                additions[owners[j]].append((key, slots[j]))
        self.buckets = [new for old, pending in zip(self.buckets, additions)
                        for new in self._update(old, pending)]
        return hints
