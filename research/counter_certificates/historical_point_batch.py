"""Joint replacement proof for old points and a contiguous run of freshly allocated rows."""

from itertools import groupby

import external_prefix_caps as caps
from historical_point_vector import Pin
from packed_digit_runs import require
from vindex_history import digest, uint


def _old_pages(archive, pin, indices, highwater):
    s = archive.suite
    result = {}

    def visit(level, page_id, root, changed):
        if page_id << (s.shift * level) >= highwater:
            require(root == s.defaults[level], "allocated suffix is not empty")
            return
        history = archive.pages.get((level, page_id))
        page = history.at(root.version) if history is not None else s.empty_pages[level]
        require(page.root == root.root and (history is not None or not root.version), "unknown original page")
        result[level, page_id] = root.version, page
        if level > 1:
            for child, subset in groupby(changed, key=lambda i: i >> (s.shift * (level - 1))):
                visit(level - 1, child, page.cells[child % s.radix], list(subset))

    if indices:
        visit(s.depth, 0, pin, indices)
    return result


def _hash_pair(suite, slots, old_tags, new_tags, missing):
    pos = 0

    def visit(node, lo, hi):
        nonlocal pos
        if pos == len(slots) or slots[pos] >= hi:
            value = missing(node)
            return value, value
        if hi == lo + 1:
            require(slots[pos] == lo, "noncanonical changed digit order")
            pos += 1
            return old_tags[pos-1], new_tags[pos-1]
        mid = (lo + hi) // 2
        a, b = visit(2*node, lo, mid)
        c, d = visit(2*node+1, mid, hi)
        return suite.join(a, c), suite.join(b, d)

    return visit(1, 0, suite.radix)


def _combine(s, level, children, fresh, page, supplied, making):
    slots = [i for i, _, _, _ in children]
    if fresh:
        require(all(before == s.defaults[level-1] for _, before, _, _ in children), "nonempty old fresh child")
    elif making:
        require(all(before == page.cells[i] for i, before, _, _ in children), "different old batch inputs")
    old_tags = [s.label(level, i, before) for i, before, _, _ in children]
    new_tags = [s.label(level, i, after) for i, _, after, _ in children]
    if s.group is None:
        gathered = []
        if not fresh and not making:
            require(type(supplied) is list and all(map(digest, supplied)), "invalid joint binary frontier")
        pieces = iter(supplied) if not fresh and not making else None

        def missing(node):
            if fresh:
                return s.empty_pages[level].nodes[node]
            if making:
                gathered.append(page.nodes[node])
                return gathered[-1]
            value = next(pieces, None)
            require(value is not None, "truncated joint binary frontier")
            return value

        old, new = _hash_pair(s, slots, old_tags, new_tags, missing)
        require(pieces is None or next(pieces, None) is None, "additional joint sibling data")
        return old, new, gathered

    group = s.group
    encoded = None
    if len(slots) == s.radix:
        require(making or fresh or supplied is None, "unexpected complete-page cofactor")
        witness = group.base
    elif fresh:
        require(slots == list(range(len(slots))), "noncontiguous fresh page")
        witness = s.empty_suffix(level, len(slots))
    elif making:
        opened = set(slots)
        witness = group.base
        for i, tag in enumerate(page.labels):
            if i not in opened:
                witness = pow(witness, tag, group.modulus)
        encoded = group.wire(witness)
    else:
        witness = group.unit(supplied)
    old = new = witness
    for a, b in zip(old_tags, new_tags, strict=True):
        old = pow(old, a, group.modulus)
        new = pow(new, b, group.modulus)
    return group.wire(old), group.wire(new), encoded


def _run(suite, pin, highwater, changes, pages, encoded):
    require(isinstance(pin, Pin) and uint(pin.version) and uint(highwater) and highwater <= suite.capacity,
            "invalid original high-water")
    making = pages is not None
    if not making:
        require(type(encoded) is list and len(encoded) == 2 and encoded[0] == b'HPVbatch1' and type(encoded[1]) is list,
                "invalid original batch format")
    supplied = None if making else iter(encoded[1])
    output = []
    active = []
    last = -1
    fresh_next = highwater
    for index, old, new, count in changes:
        require(uint(index) and last < index < suite.capacity and digest(old) and digest(new)
                and uint(count) and count > 0, "invalid ordered point changes")
        if index >= highwater:
            require(index == fresh_next and old == suite.defaults[0].root, "sparse allocation above original high-water")
            fresh_next += 1
        active.append((index, Pin(0, old), Pin(0, new), count))
        last = index
    for level in range(1, suite.depth + 1):
        parents = []
        for page_id, group in groupby(active, key=lambda x: x[0] // suite.radix):
            changes_here = [(i % suite.radix, before, after, count) for i, before, after, count in group]
            fresh = page_id << (suite.shift * level) >= highwater
            page = evidence = None
            if fresh:
                version = 0
            elif making:
                version, page = pages[level, page_id]
            else:
                item = next(supplied, None)
                require(type(item) is list and len(item) == 2 and uint(item[0]), "missing original batch page")
                version, evidence = item
            old, new, gathered = _combine(suite, level, changes_here, fresh, page, evidence, making)
            if making and not fresh:
                output.append([version, gathered])
            count = sum(x[3] for x in changes_here)
            require(uint(version + count), "local batch version overflow")
            parents.append((page_id, Pin(version, old), Pin(version + count, new), count))
        active = parents
    end = object()
    require(making or next(supplied, end) is end, "additional original batch pages")
    if active:
        require(len(active) == 1 and active[0][1] == pin, "joint change differs from the pinned point array")
    result = active[0][2] if active else pin
    return result, caps.encode([b'HPVbatch1', output]) if making else None


def prove(archive, pin, highwater, changes):
    changes = tuple(changes)
    pages = _old_pages(archive, pin, [x[0] for x in changes], highwater)
    return _run(archive.suite, pin, highwater, changes, pages, None)


def verify(suite, pin, highwater, changes, packet):
    return _run(suite, pin, highwater, changes, None, caps.decode(packet))[0]
