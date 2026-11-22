"""Minimize the distinct intermediate page versions needed by independent consecutive replay groups."""

from dataclasses import dataclass

from packed_digit_runs import require
from vindex_history import digest, uint


@dataclass(frozen=True)
class Plan:
    cuts: tuple
    paid_bytes: int
    groups: int
    initial_pages: int
    changed_versions: int


def history(rows):
    """Return paid-version candidate intervals, their contents, and the frame's first page values."""
    states, spans, initial = {}, [], {}
    writes = 0
    for t, entry in enumerate(rows, 1):
        prev_page = -1
        for page, before, after in entry:
            require(uint(page) and prev_page < page and digest(before) and digest(after),
                    "unordered footprint or invalid page digest")
            prev_page = page
            if page not in states:
                initial[page] = before
            value, birth, _ = states.get(page, (before, 0, 0))
            require(value == before, "page history disagrees between consecutive uses")
            if before == after:
                states[page] = value, birth, t
            else:
                if birth:
                    spans.append((birth, t, before))
                states[page] = after, t, t
                writes += 1
    spans.extend((birth, last, value) for value, birth, last in states.values() if 0 < birth < last)
    return spans, initial, writes


def lifetimes(rows):
    """Return [birth,last input use) intervals for versions that can cross a replay cut."""
    spans, initial, writes = history(rows)
    return [(birth, end) for birth, end, _ in spans], len(initial), writes


def raw_version_keys(rows, cuts):
    """Return (address, write's one-based segment) required on entry to each group."""
    ends = tuple(cuts)
    require((not rows and not ends) or (ends and ends[-1] == len(rows)) and
            all(type(y) is int and x < y for x, y in zip((0, *ends), ends)), "incomplete replay partition")
    values, result = {}, []
    first = 0
    for end in ends:
        incoming = {}
        for j in range(first, end):
            previous = -1
            for addr, before, after in rows[j]:
                require(uint(addr) and addr > previous and digest(before) and digest(after), "invalid replay page")
                previous = addr
                value, birth = values.get(addr, (before, 0))
                require(value == before, "different replay version")
                incoming.setdefault(addr, birth)
                values[addr] = after, birth if before == after else j+1
        result.append(tuple(sorted(incoming.items())))
        first = end
    return result


class PrefixMinimum:
    """Range-add over a prefix, point insertion/expiry, and a global lexicographic minimum."""

    def __init__(self, count):
        self.width = 1 << (count - 1).bit_length()
        self.best = [None] * (2*self.width)
        self.lazy = [0] * (2*self.width)

    def _add(self, node, value):
        item = self.best[node]
        if item is not None:
            self.best[node] = item[0]+value, item[1], item[2]
            self.lazy[node] += value

    def _push(self, node):
        value = self.lazy[node]
        if value:
            self._add(2*node, value)
            self._add(2*node+1, value)
            self.lazy[node] = 0

    def _pull(self, node):
        a, b = self.best[2*node:2*node+2]
        self.best[node] = b if a is None else a if b is None else min(a, b)

    def prefix_add(self, end, value):
        def visit(node, start, size):
            if start + size <= end:
                self._add(node, value)
            elif start < end:
                self._push(node)
                half = size // 2
                visit(2*node, start, half)
                visit(2*node+1, start+half, half)
                self._pull(node)

        if value:
            visit(1, 0, self.width)

    def set(self, index, item):
        pos = self.width + index
        for height in reversed(range(1, self.width.bit_length())):
            self._push(pos >> height)
        self.best[pos], self.lazy[pos] = item, 0
        while pos > 1:
            pos //= 2
            self._pull(pos)


def _limits(rows, cycles, max_cycles, max_pages):
    require(len(cycles) == len(rows) and type(max_cycles) is int and type(max_pages) is int
            and min(max_cycles,max_pages) >= 0, "invalid replay capacities")
    lo = cpu = 0
    references, left = {}, [0]
    for j, (row, amount) in enumerate(zip(rows, cycles, strict=True)):
        require(type(amount) is int and 0 <= amount <= max_cycles and len(row) <= max_pages,
                "original segment exceeds one worker's capacity")
        cpu += amount
        for addr, _, _ in row:
            references[addr] = references.get(addr, 0) + 1
        while cpu > max_cycles or len(references) > max_pages:
            cpu -= cycles[lo]
            for addr, _, _ in rows[lo]:
                references[addr] -= 1
                if not references[addr]:
                    del references[addr]
            lo += 1
        assert lo <= j
        left.append(lo)
    return left


def partition(rows, cycles, *, max_cycles, max_pages, page_bytes=1024, group_fee=0, max_groups=None):
    require(type(page_bytes) is int and page_bytes >= 0 and type(group_fee) is int and group_fee >= 0
            and (max_groups is None or type(max_groups) is int and max_groups >= 0), "invalid replay price")
    spans, initial, writes = lifetimes(rows)
    k = len(rows)
    left = _limits(rows, cycles, max_cycles, max_pages)
    if not k:
        return Plan((), 0, 0, 0, 0)
    events = [{} for _ in range(k + 1)]
    for p, u in spans:
        events[p][p] = events[p].get(p, 0) + page_bytes
        events[u][p] = events[u].get(p, 0) - page_bytes

    def sweep(previous):
        tree = PrefixMinimum(k + 1)
        costs, parents = [None] * (k+1), [-1] * (k+1)
        initial_cost = (0, 0) if previous is None else previous[0]
        if initial_cost is not None:
            tree.set(0, (*initial_cost, 0))
        active = 0
        for y in range(1, k+1):
            while active < left[y]:
                tree.set(active, None)
                active += 1
            for p, delta in events[y].items():
                tree.prefix_add(p, delta)
            best = tree.best[1]
            if best is not None:
                costs[y] = best[0] + group_fee, best[1] + 1
                parents[y] = best[2]
            value = costs[y] if previous is None else previous[y]
            if value is not None:
                tree.set(y, (*value, y))
        return costs, parents

    if max_groups is None or max_groups >= k:
        costs, parents = sweep(None)
        score = costs[k]
        end, path = k, []
        while end:
            path.append(end)
            end = parents[end]
    else:
        previous, steps = [(0, 0)] + [None]*k, []
        score = None
        for _ in range(max_groups):
            previous, parents = sweep(previous)
            steps.append(parents)
            if previous[k] is not None and (score is None or previous[k] < score):
                score = previous[k]
        require(score is not None, "worker count cannot cover the original execution within both budgets")
        end, path = k, []
        for level in reversed(range(score[1])):
            path.append(end)
            end = steps[level][end]
        assert not end
    assert score is not None and len(path) == score[1]
    return Plan(tuple(reversed(path)), score[0] - group_fee*score[1], score[1], initial, writes)
