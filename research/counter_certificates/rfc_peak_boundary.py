"""Factor original RFC queries into per-head, per-boundary and immutable aligned path statements."""

from dataclasses import dataclass
from struct import pack

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion
from rfc_source_batch import fold
from vindex_history import digest, uint


def peak_for(n, position):
    require(uint(n) and uint(position) and position < n, "invalid original position")
    height = (n ^ position).bit_length() - 1
    prefix = n >> (height + 1)
    return prefix.bit_count(), prefix << (height + 1), height


def child_height(height, factor):
    return min(height - 1, factor * height.bit_length())


def row_leaf(context, n, index, row):
    return TreeHash.leaf(caps.frame(b"peak-row-v1", (context, pack(">QQ", n, index), *row)))


class Table:
    def __init__(self, context, n, peaks):
        require(uint(n) and n > 0 and len(peaks) == n.bit_count() and all(map(digest, peaks)), "incorrect peak list")
        suffixes = [None] * len(peaks)
        suffix = None
        for i in range(len(peaks)-1, -1, -1):
            suffix = peaks[i] if suffix is None else TreeHash.join(peaks[i], suffix)
            suffixes[i] = suffix
        self.peaks, self.raw = tuple(peaks), suffix
        self.rows, self.tree = [], Directory(TreeHash, True)
        prefix = caps.hashed(b"peak-prefix-zero", context)
        for k, peak in enumerate(peaks):
            row = prefix, suffixes[k], peak
            self.rows.append(row)
            self.tree.append_leaf(row_leaf(context, n, k, row))
            prefix = caps.hashed(b"peak-prefix-next", context, prefix, peak)

    def open(self, k):
        return [list(self.rows[k]), list(inclusion_path(self.tree.at(len(self.peaks)), k))]


class Slice:
    def __init__(self, archive, base, size):
        self.archive, self.base, self.n = archive, base, size

    def subroot(self, start, size):
        require(start >= 0 and size > 0 and start + size <= self.n, "invalid local subtree")
        return fold(self.archive.peaks(self.base + start, size))


@dataclass(frozen=True, slots=True)
class Head:
    size: int
    raw: bytes


class Archive:
    """Store literal RFC witnesses. Each short argument in the analysis has one corresponding statement."""

    def __init__(self, context, horizon, factor):
        require(digest(context) and uint(horizon) and horizon > 0 and type(factor) is int and factor >= 1, "invalid profile")
        self.context, self.horizon, self.factor = context, horizon, factor
        self.tree = Directory(TreeHash, True)
        self.heads, self.tables, self.pending, self.local, self.shortcut = {}, {}, {}, {}, {}

    def subtree(self, start, height):
        require(start % (1 << height) == 0 and start + (1 << height) <= self.tree.count, "unsealed subtree")
        return self.tree.layers[height][start >> height]

    def peaks(self, base, size):
        result = []
        while size:
            h = size.bit_length() - 1
            result.append(self.subtree(base, h))
            base += 1 << h
            size -= 1 << h
        return tuple(result)

    def append(self, raw):
        require(self.tree.count < self.horizon, "original horizon reached")
        self.tree.append_leaf(TreeHash.leaf(raw))
        t = self.tree.count
        for height in range(1, (t & -t).bit_length()):
            start = t - (1 << height)
            child = child_height(height, self.factor)
            for pos in range(start, t, 1 << child):
                siblings = tuple(self.subtree(((pos >> j) ^ 1) << j, j) for j in range(child, height))
                self.shortcut[pos, height] = self.subtree(pos, child), siblings
        for m, height in self.pending.pop(t, ()):
            width = 1 << height
            base = t - width
            self.local[m, height] = consistency_path(Slice(self, base, width), m - base)

    def publish(self):
        t = self.tree.count
        raw = self.tree.root()
        if t not in self.heads and t:
            self.tables[t] = Table(self.context, t, self.peaks(0, t))
            require(self.tables[t].raw == raw, "different original tree head")
            for j in range(self.horizon.bit_length()):
                end = (((t - 1) >> j) + 1) << j
                if t < end <= self.horizon:
                    self.pending.setdefault(end, []).append((t, j))
        self.heads[t] = Head(t, raw)
        return self.heads[t]

    def row(self, n, k):
        table = self.tables[n]
        return [list(table.peaks), table.open(k)]

    def consistency(self, m, n):
        require(m in self.heads and n in self.heads and 0 <= m <= n, "unpublished endpoints")
        if not m or m == n:
            return caps.encode([])
        k, base, h = peak_for(n, m-1)
        local = () if m-base == 1 << h else self.local[m, h]
        return caps.encode([self.row(m, k), self.row(n, k), list(local)])

    def position(self, n, i):
        require(n in self.tables, "unpublished inclusion cutoff")
        k, _, height = peak_for(n, i)
        jumps = []
        while height:
            h = child_height(height, self.factor)
            child, path = self.shortcut[(i >> h) << h, height]
            jumps.append([child, list(path)])
            height = h
        return caps.encode([self.row(n, k), jumps])


def checked_row(context, head, k, entry):
    require(type(entry) is list and len(entry) == 2 and type(entry[0]) is list and type(entry[1]) is list and
            len(entry[1]) == 2, "incorrect peak statement")
    # Full local witness for the head argument. This is the work a short backend would replace.
    table = Table(context, head.size, entry[0])
    require(table.raw == head.raw, "incorrect signed original root")
    row, path = entry[1]
    require(type(row) is list and len(row) == 3 and all(map(digest, row)) and type(path) is list, "bad peak row")
    verify_inclusion(len(table.peaks), k, row_leaf(context, head.size, k, row), table.tree.root(), tuple(path))
    return row


def check_consistency(context, old, new, packet):
    require(digest(context) and uint(old.size) and uint(new.size) and old.size <= new.size and
            digest(old.raw) and digest(new.raw), "invalid original heads")
    fields = caps.decode(packet)
    if not old.size or old.size == new.size:
        require(fields == [], "unneeded boundary evidence")
        verify_consistency(old.size, new.size, old.raw, new.raw, ())
        return
    require(type(fields) is list and len(fields) == 3 and type(fields[2]) is list, "incorrect consistency packet")
    k, base, h = peak_for(new.size, old.size-1)
    left = checked_row(context, old, k, fields[0])
    right = checked_row(context, new, k, fields[1])
    require(left[0] == right[0], "different preceding perfect subtrees")
    verify_consistency(old.size-base, 1 << h, left[1], right[2], tuple(fields[2]))


def check_position(context, factor, head, i, raw, packet):
    require(digest(context) and type(factor) is int and factor > 0, "invalid position profile")
    k, _, height = peak_for(head.size, i)
    fields = caps.decode(packet)
    require(type(fields) is list and len(fields) == 2 and type(fields[1]) is list, "incorrect position packet")
    parent = checked_row(context, head, k, fields[0])[2]
    for item in fields[1]:
        require(height > 0 and type(item) is list and len(item) == 2 and digest(item[0]) and
                type(item[1]) is list, "incorrect static path")
        h = child_height(height, factor)
        size = 1 << (height-h)
        verify_inclusion(size, (i >> h) % size, item[0], parent, tuple(item[1]))
        parent, height = item[0], h
    require(height == 0 and TreeHash.leaf(raw) == parent, "different original record")
