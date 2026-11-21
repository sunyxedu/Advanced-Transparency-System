"""Batch fixed-basis CRT changes without witness data for unchanged cells or fresh pages."""

from itertools import groupby

from clocked_crt_batch import _old_pages
import external_prefix_caps as caps
from historical_point_vector import Pin
from packed_digit_runs import require
from vindex_history import digest, uint


def _run(s, pin, highwater, changes, pages, wire):
    require(isinstance(pin, Pin) and uint(pin.version) and uint(highwater) and highwater <= s.capacity,
            "invalid fixed CRT batch anchor")
    making = pages is not None
    if not making:
        require(type(wire) is list and len(wire) == 3 and wire[0] == b'CRT-fixedB1' and type(wire[1]) is list
                and type(wire[2]) is list, "invalid fixed CRT batch format")
    active, digits = [], set()
    previous, fresh_next = -1, highwater
    for index, before, after, count in changes:
        require(uint(index) and previous < index < s.capacity and digest(before) and digest(after)
                and uint(count) and count > 0, "invalid fixed CRT batch changes")
        if index >= highwater:
            require(index == fresh_next and before == s.defaults[0].root, "unordered fresh CRT cells")
            fresh_next += 1
        active.append((index, Pin(0, before), Pin(0, after), count))
        digits.update((index >> (level*s.shift)) % s.radix for level in range(s.depth))
        previous = index
    ordered = sorted(digits)
    evidence = [s.fixed.evidence(d) for d in ordered] if making else wire[1]
    require(len(ordered) == len(evidence), "wrong number of public CRT basis openings")
    bases = {d: s.fixed_reader.basis(d, e) for d, e in zip(ordered, evidence, strict=True)}
    incoming, outgoing = iter(()) if making else iter(wire[2]), []
    for level in range(1, s.depth+1):
        next_level = []
        for page_id, subset in groupby(active, key=lambda a: a[0] // s.radix):
            entries = [(index % s.radix, a, b, count) for index, a, b, count in subset]
            fresh = page_id << (s.shift * level) >= highwater
            if fresh:
                version, openings = 0, None
            elif making:
                version, cells = pages[level, page_id]
                values = [s.message(level, i, cell) for i, cell in enumerate(cells)] if version else None
                openings = [s.fixed.member(d, values) for d, _, _, _ in entries] if version else None
                outgoing.append([version, openings])
            else:
                rec = next(incoming, None)
                require(type(rec) is list and len(rec) == 2 and uint(rec[0]), "missing original fixed CRT page")
                version, openings = rec
            if version == 0:
                require(openings is None and all(a == s.defaults[level-1] for _, a, _, _ in entries),
                        "invalid original empty CRT page")
                old = s.defaults[level].root
            else:
                require(type(openings) is list and len(openings) == len(entries), "wrong fixed CRT page opening count")
                roots = [s.original_root(level, d, a, w) for (d, a, _, _), w in zip(entries, openings, strict=True)]
                old = roots[0]
                require(all(r == old for r in roots), "inconsistent old CRT slot roots")
            new = s.group.unit(old)
            writes = 0
            for d, a, b, n in entries:
                diff = s.message(level, d, b) - s.message(level, d, a)
                new = (new * pow(bases[d], diff, s.group.modulus)) % s.group.modulus
                writes += n
            require(uint(version+writes), "fixed CRT batch clock overflow")
            next_level.append((page_id, Pin(version, old), Pin(version+writes, s.group.wire(new)), writes))
        active = next_level
    end = object()
    require(next(incoming, end) is end and (not active or len(active) == 1 and active[0][1] == pin),
            "inconsistent pinned CRT batch")
    return active[0][2] if active else pin, caps.encode([b'CRT-fixedB1', evidence, outgoing]) if making else None


def prove(archive, pin, highwater, changes):
    changes = tuple(changes)
    pages = _old_pages(archive, pin, highwater, [x[0] for x in changes])
    return _run(archive.suite, pin, highwater, changes, pages, None)


def verify(suite, pin, highwater, changes, packet):
    return _run(suite, pin, highwater, changes, None, caps.decode(packet))[0]
