"""Reconstruct original versioned root expressions from birth/death annotations at one issued state."""

from dataclasses import replace

import clocked_crt_vector as crt
from historical_point_vector import Pin, PreparedPage
from packed_digit_runs import require
from single_row_history import Row
from vindex_history import uint


def rebuild(profile, records, size, produced, consumed):
    s = profile.points
    require(uint(size) and size <= profile.capacity and uint(produced) and 1 <= produced <= s.capacity
            and uint(consumed) and consumed < produced, "invalid source state dimensions")
    active = []
    count = 0
    for ordinal, record in enumerate(records):
        require(ordinal < produced and type(record) in (tuple, list) and len(record) == 2, "unexpected row disclosure")
        body, death = record
        row = Row.read(body, produced)
        require(row.ordinal == ordinal and row.born <= size and (death is None or uint(death) and death <= size),
                "invalid original lifetime disclosure")
        tag = profile.tag(row, death)
        active.append((Pin(0, tag), 1 + int(death is not None)))
        count += int(death is not None)
    require(len(active) == produced and count == consumed, "incomplete original live/dead rows")
    for level in range(1, s.depth+1):
        parents = []
        for offset in range(0, len(active), s.radix):
            group = active[offset:offset+s.radix]
            version = sum(v for _, v in group)
            cells = [pin for pin, _ in group] + [s.defaults[level-1]] * (s.radix - len(group))
            root = (s.page_root(level, version, cells)[0] if isinstance(s, crt.Suite)
                    else PreparedPage(s, level, cells).root)
            parents.append((Pin(version, root), version))
        active = parents
    require(len(active) == 1 and active[0][0].version == produced+consumed, "wrong rebuilt vector clock")
    return active[0][0]


def transfer(old_profile, new_profile, state, records):
    """Verify a layout change for a previously authenticated state using the same semantic row domain."""
    old_profile.valid(state)
    require(old_profile.semantic_id == new_profile.semantic_id and old_profile.policy == new_profile.policy
            and old_profile.initial_vm == new_profile.initial_vm, "different original semantic namespace")
    rows = tuple(records)
    spec = state.size, state.produced, state.consumed
    require(rebuild(old_profile, rows, *spec) == state.pin, "row table differs from the authenticated old layout")
    new = replace(state, pin=rebuild(new_profile, rows, *spec))
    new_profile.valid(new)
    return new
