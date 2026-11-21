"""Authenticate all unchanged CRT cells when a source batch rotates each touched page clock."""

from itertools import groupby

import external_prefix_caps as caps
from historical_point_vector import Pin
from packed_digit_runs import require
from vindex_history import digest, uint


def _old_pages(archive, root, highwater, indices):
    result = {}
    s = archive.suite

    def visit(level, page_id, pin, changed):
        if page_id << (s.shift*level) >= highwater:
            require(pin == s.defaults[level], "nonempty original CRT suffix")
            return
        hist = archive.pages.get((level, page_id))
        if hist is None:
            require(pin == s.defaults[level], "unknown original CRT node")
            cells = [s.defaults[level-1]] * s.radix
        else:
            cells = hist.at(pin.version)
            require(hist.heads[pin.version] == pin.root, "incorrect historical CRT node")
        result[level, page_id] = pin.version, cells
        if level > 1:
            for child, subset in groupby(changed, key=lambda i: i >> (s.shift*(level-1))):
                visit(level-1, child, cells[child % s.radix], list(subset))

    if indices:
        visit(s.depth, 0, root, indices)
    return result


def _run(s, pin, highwater, changes, pages, encoded):
    require(isinstance(pin, Pin) and uint(pin.version) and uint(highwater) and highwater <= s.capacity,
            "invalid original CRT batch")
    making = pages is not None
    if not making:
        require(type(encoded) is list and len(encoded) == 2 and encoded[0] == b'CRT-batch1' and type(encoded[1]) is list,
                "incorrect CRT batch proof")
    incoming = iter(()) if making else iter(encoded[1])
    outgoing, active = [], []
    last, expected = -1, highwater
    for i, old, new, count in changes:
        require(uint(i) and last < i < s.capacity and digest(old) and digest(new) and uint(count) and count > 0,
                "invalid original CRT edits")
        if i >= highwater:
            require(i == expected and old == s.defaults[0].root, "sparse fresh CRT allocation")
            expected += 1
        active.append((i, Pin(0, old), Pin(0, new), count))
        last = i
    for level in range(1, s.depth+1):
        parents = []
        for page_id, part in groupby(active, key=lambda x: x[0] // s.radix):
            group = {i % s.radix: (a, b, c) for i, a, b, c in part}
            fresh = page_id << (s.shift * level) >= highwater
            if fresh:
                version, rest = 0, None
            elif making:
                version, actual = pages[level, page_id]
                rest = [[cell.version, cell.root] for d, cell in enumerate(actual) if d not in group] if version else None
                outgoing.append([version, rest])
            else:
                entry = next(incoming, None)
                require(type(entry) is list and len(entry) == 2 and uint(entry[0]), "missing original CRT batch page")
                version, rest = entry
            if not version:
                require(rest is None and all(a == s.defaults[level-1] for a, _, _ in group.values()), "bad initial CRT cells")
                before = [s.defaults[level-1]] * s.radix
                old_root = s.defaults[level].root
            else:
                require(type(rest) is list and len(rest) == s.radix-len(group), "incorrect old CRT cell cover")
                other = iter(rest)
                before = [group[d][0] if d in group else s.child(level-1, next(other)) for d in range(s.radix)]
                old_root = s.page_root(level, version, before)[0]
            total = sum(c for _, _, c in group.values())
            require(uint(version+total), "original CRT version overflow")
            for d, (_, new, _) in group.items():
                before[d] = new
            root, _ = s.page_root(level, version+total, before)
            parents.append((page_id, Pin(version, old_root), Pin(version+total, root), total))
        active = parents
    end = object()
    require(next(incoming, end) is end and (not active or len(active) == 1 and active[0][1] == pin),
            "CRT batch differs from its original head")
    return active[0][2] if active else pin, caps.encode([b'CRT-batch1', outgoing]) if making else None


def prove(archive, pin, highwater, changes):
    changes = tuple(changes)
    pages = _old_pages(archive, pin, highwater, [v[0] for v in changes])
    return _run(archive.suite, pin, highwater, changes, pages, None)


def verify(suite, pin, highwater, changes, packet):
    return _run(suite, pin, highwater, changes, None, caps.decode(packet))[0]
