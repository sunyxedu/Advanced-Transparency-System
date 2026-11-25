"""Serve independently transferable native VIndex proofs from a cache sized by original root lifetimes."""

from itertools import pairwise
from pathlib import Path

from ct_semantic_index import varint
from packed_digit_runs import require
from vindex_dated_storage import Archive, _Sections, _rank, _write
from vindex_external_audit import mpt_join, mpt_leaf


MAGIC = b"VDlives1"


def native_lifetimes(plan):
    """Cross-check site birth/death against the dates reachable via actual immutable child handles."""
    count = len(plan.hashes)
    require(len(set(plan.hashes)) == count, "distinct Torchwood rows share a native expression")
    first = [plan.epochs + 1] * count
    last = [0] * count
    visits = [0] * count
    for date, handle in enumerate(plan.root_ids):
        if handle:
            i = handle - 1
            first[i] = min(first[i], date)
            last[i] = date
            visits[i] += 1
    for physical in range(count, 0, -1):
        i = plan.id_by_old[physical]
        require(visits[i] > 0, "unreachable original map handle")
        if i < plan.branch_rows:
            for child in plan.pairs[i]:
                first[child] = min(first[child], first[i])
                last[child] = max(last[child], last[i])
                visits[child] += visits[i]
    starts = [*plan.branch_starts, *(plan.branch_rows + j for j in plan.leaf_starts)]
    for start, dates in zip(starts, plan.site_epochs, strict=True):
        for i, (a, stop) in enumerate(pairwise([*dates, plan.epochs + 1]), start):
            require((first[i], last[i], visits[i]) == (a, stop - 1, stop - a),
                    "site lifetime differs from original root reachability")
    pins = {handle - 1 for handle in plan.root_ids if handle}
    rows = [i for i in range(count) if i not in pins]
    return pins, rows, [(first[i] - 1, last[i] - 1) for i in rows]


def write_cache(plan, path, pins, rows, retained):
    flags = bytearray(len(plan.hashes))
    for i in pins:
        flags[i] = 1
    for i, keep in zip(rows, retained, strict=True):
        flags[i] = keep
    return _write(path, MAGIC, [plan.identity, len(flags)], {
        "present": _rank(flags),
        "words": (b"".join(d for d, flag in zip(plan.hashes, flags, strict=True) if flag), []),
    })


class _Words(_Sections):
    def get(self, i):
        at, _, n, counter_bytes, mask_bytes = self.tables["present"]
        require(0 <= i < n, "invalid native cache handle")
        block, bit = divmod(i, 8 * mask_bytes)
        width = mask_bytes + counter_bytes
        data = self.take(at + block * width, width)
        mask = int.from_bytes(data[counter_bytes:], "little")
        if not mask & (1 << bit):
            return None
        before = int.from_bytes(data[:counter_bytes], "little") + (mask & ((1 << bit) - 1)).bit_count()
        return self.digest("words", before)


class Reader(Archive):
    def __init__(self, folder, source, cache, *, routing="rank", mapped=False, meter=True):
        super().__init__(folder, source, routing, leaf_hashes=False, mapped=mapped, meter=meter)
        try:
            self.words = _Words(Path(folder) / cache, (MAGIC,), mapped=mapped, meter=meter)
            require(self.words.config == [self.meta.config[0], self.j + self.g]
                    and self.map.tables["digests"][1] == 0, "different original native cache or hidden digest table")
        except BaseException:
            if hasattr(self, "words"):
                self.words.close()
            super().close()
            raise
        self.reset()

    def close(self):
        self.words.close()
        super().close()

    def reset(self):
        super().reset()
        self.words.reset()
        self.memo = {}
        self.leaf_calls = self.sha_blocks = 0

    def reads(self):
        calls, size, pages = super().reads()
        return calls + self.words.calls, size + self.words.bytes, pages + len(self.words.pages)

    def batch(self, epoch, keys):
        self.reset()
        return self.root(epoch), [self.lookup(epoch, key) for key in keys]

    def _hash(self, i):
        if i in self.memo:
            return self.memo[i]
        stack = [(i, None)]
        while stack:
            node, children = stack.pop()
            if node in self.memo:
                continue
            if children is not None:
                left, right = children
                site = self.meta.rank("branch_sites", node) - 1
                split = self.meta.number("bits", site)
                self.memo[node] = mpt_join(split, self.memo[left], self.memo[right])
                self.hash_calls += 1
                self.sha_blocks += 2
                continue
            digest = self.words.get(node)
            if digest is not None:
                self.memo[node] = digest
            elif node >= self.j:
                key, data = self._leaf(node)
                self.memo[node] = mpt_leaf(key, data[-1])
                self.hash_calls += 1
                self.leaf_calls += 1
                message = 1 + len(varint(len(key))) + len(key) + 1 + 32
                self.sha_blocks += (message + 9 + 63) // 64
            else:
                pair = self._children(node)
                stack.extend(((node, pair), (pair[1], None), (pair[0], None)))
        return self.memo[i]

    def restore(self, epoch):
        """Read/reconstruct the whole old directory into the batch memo; root is already a public word."""
        self.reset()
        root = self._root_id(epoch)
        if root >= 0:
            pending = [(root, False)]
            while pending:
                i, expanded = pending.pop()
                if expanded or i >= self.j:
                    self._hash(i)
                else:
                    left, right = self._children(i)
                    pending.extend(((i, True), (right, False), (left, False)))
        return self.root(epoch)
