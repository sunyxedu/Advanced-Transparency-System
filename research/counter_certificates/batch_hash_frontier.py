"""Open or replace q sorted leaves using a fixed q-sized top and short binary paths below it."""

from hashlib import sha256
from struct import pack

from packed_digit_runs import require
from vindex_history import digest, uint


def order(keys, width):
    """LSD radix sort of distinct nonnegative word-sized digits with at most q counters per pass."""
    if len(keys) < 2:
        return keys
    bits = len(keys).bit_length()-1
    radix = 1 << bits
    for shift in range(0, (width-1).bit_length(), bits):
        buckets = [[] for _ in range(radix)]
        for key in keys:
            buckets[(key >> shift) & (radix-1)].append(key)
        keys = [key for bucket in buckets for key in bucket]
    return keys


def shape(width, count):
    require(uint(width) and width.bit_count() == 1 and uint(count) and 0 < count <= width,
            'invalid hash batch shape')
    buckets = 1 << (count.bit_length()-1)
    depth = (width // buckets).bit_length()-1
    return buckets, depth


def fold(join, row):
    while len(row) > 1:
        row = [join(a, b) for a, b in zip(row[::2], row[1::2], strict=True)]
    return row[0]


def path_root(join, index, leaf, path):
    for sibling in path:
        leaf = join(sibling, leaf) if index & 1 else join(leaf, sibling)
        index >>= 1
    return leaf


def check(join, width, replacements, witness):
    """Return the two roots. Unused buckets have identical before and after roots."""
    buckets, depth = shape(width, len(replacements))
    require(type(witness) is list and len(witness) == 2, 'missing batch frontier')
    before, paths = witness
    require(type(before) is list and len(before) == buckets and all(map(digest, before))
            and type(paths) is list and len(paths) == len(replacements), 'invalid batch frontier lengths')
    original = fold(join, before)
    after = before.copy()
    last = -1
    for (index, old, new), path in zip(replacements, paths, strict=True):
        require(uint(index) and last < index < width and digest(old) and digest(new)
                and type(path) is list and len(path) == depth and all(map(digest, path)),
                'invalid or repeated fixed-frontier position')
        bucket = index >> depth
        require(path_root(join, index, old, path) == after[bucket], 'different native bucket')
        after[bucket] = path_root(join, index, new, path)
        last = index
    return original, fold(join, after)


def stream_check(join, width, replacements, witness):
    """Check the bucket routing through two sequential scans, without indexing a witness array by a secret."""
    buckets, depth = shape(width, len(replacements))
    before, after, used, paths = witness
    require(len(before) == len(after) == len(used) == buckets and all(map(digest, before)) and all(map(digest, after))
            and type(used) is bytes and len(paths) == len(replacements), 'invalid streamed hash batch')

    def add(state, digit, first, last):
        return sha256(b'HCstream1'+state+pack('>Q', digit)+first+last).digest()

    wanted = actual = sha256(b'HCstream0').digest()
    selected = groups = 0
    for d, (left, right, flag) in enumerate(zip(before, after, used, strict=True)):
        require(flag in (0, 1) and (flag or left == right), 'unauthorized changed bucket')
        if flag:
            selected += 1
            wanted = add(wanted, d, left, right)
    previous = bucket = -1
    first = last = None
    for (index, old, new), path in zip(replacements, paths, strict=True):
        require(uint(index) and previous < index < width and digest(old) and digest(new)
                and len(path) == depth and all(map(digest, path)), 'invalid streamed native slot')
        entering = path_root(join, index, old, path)
        d = index >> depth
        if d != bucket:
            if bucket >= 0:
                actual = add(actual, bucket, first, last)
            first = entering
            groups += 1
        else:
            require(entering == last, 'nonconsecutive changes in a bucket')
        last = path_root(join, index, new, path)
        previous, bucket = index, d
    actual = add(actual, bucket, first, last)
    require(selected == groups and wanted == actual, 'different selected native bucket stream')
    return fold(join, before), fold(join, after)


class Tree:
    def __init__(self, leaves, join):
        width = len(leaves)
        shape(width, width)
        require(all(map(digest, leaves)), 'invalid hash batch leaves')
        self.width, self.join = width, join
        self.nodes = [None] * width + list(leaves)
        for i in range(width-1, 0, -1):
            self.nodes[i] = join(self.nodes[2*i], self.nodes[2*i+1])

    def witness(self, replacements, *, read_only=False):
        """Write changed suffix paths, then rebuild the entire top once."""
        buckets, depth = shape(self.width, len(replacements))
        before = self.nodes[buckets:2*buckets]
        last = -1
        for index, old, new in replacements:
            require(uint(index) and last < index < self.width and digest(new)
                    and self.nodes[self.width+index] == old and (not read_only or old == new),
                    'invalid native batch input')
            last = index
        paths = []
        for index, _, new in replacements:
            pos = self.width + index
            if not read_only:
                self.nodes[pos] = new
            siblings = []
            for _ in range(depth):
                siblings.append(self.nodes[pos^1])
                pos //= 2
                if not read_only:
                    self.nodes[pos] = self.join(self.nodes[2*pos], self.nodes[2*pos+1])
            paths.append(siblings)
        if not read_only:
            for pos in range(buckets-1, 0, -1):
                self.nodes[pos] = self.join(self.nodes[2*pos], self.nodes[2*pos+1])
        return [before, paths]

    def stream(self, replacements, *, read_only=False):
        before, paths = self.witness(replacements, read_only=read_only)
        buckets, depth = shape(self.width, len(replacements))
        used = bytearray(buckets)
        for index, _, _ in replacements:
            used[index >> depth] = 1
        return [before, self.nodes[buckets:2*buckets], bytes(used), paths]
