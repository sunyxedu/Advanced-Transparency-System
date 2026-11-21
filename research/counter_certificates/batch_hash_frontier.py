"""Open or replace q sorted leaves using a fixed q-sized top and short binary paths below it."""

from packed_digit_runs import require
from vindex_history import digest, uint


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
