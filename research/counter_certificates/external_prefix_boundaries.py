"""Bind every group endpoint to one raw RFC history and localize a directory disagreement."""

import checkpoint_service as service
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
import rfc_source_batch as rfc
from vindex_history import digest


def state_digest(context, state):
    return caps.hashed(b"CAPLOGS1", context, state.encode())


def evidence(headers, states, tree, *, provisional=False):
    span = caps.cover_span(headers, provisional=provisional)
    old = states[span.lo]
    cut = tree.at(states[span.hi].size)
    rows = []
    for header in headers:
        new = states[header.span.hi]
        start = old.size
        pieces = []
        for width in rfc.aligned_widths(start, new.size):
            pieces.append(cut.subroot(start, width))
            start += width
        rows.append([new.encode(), pieces])
        old = new
    return caps.encode([states[0].encode(), rows])


def check(context, headers, packet, *, provisional=False, atom_rows=None):
    span = caps.cover_span(headers, provisional=provisional)
    if atom_rows is not None:
        require(type(atom_rows) is int and 0 < atom_rows < 1 << 64, "invalid original block size")
    value = caps.decode(packet)
    require(type(value) is list and len(value) == 2 and type(value[1]) is list
            and len(value[1]) == len(headers), "incomplete raw boundary certificate")
    old = service.State.decode(value[0])
    require(old.size == 0 and old.raw == TreeHash.empty and state_digest(context, old) == span.before,
            "wrong boundary genesis")
    states, stack = [old], []
    for index, (header, row) in enumerate(zip(headers, value[1], strict=True)):
        require(type(row) is list and len(row) == 2 and type(row[1]) is list, "invalid boundary opening")
        new = service.State.decode(row[0])
        require(new.size > old.size and state_digest(context, new) == header.span.after,
                "changed boundary state or non-increasing raw sizes")
        if atom_rows is not None:
            if provisional and index == len(headers)-1:
                require(0 < new.size-old.size < atom_rows, "wrong unfinished raw block")
            else:
                require(new.size == header.span.hi*atom_rows, "wrong complete raw block")
        widths = rfc.aligned_widths(old.size, new.size)
        require(len(row[1]) == len(widths) and all(map(digest, row[1])), "incorrect raw boundary frontier")
        for width, node in zip(widths, row[1], strict=True):
            rfc.push_aligned(stack, width, node)
        require(rfc.fold(tuple(h for _,h in stack)) == new.raw, "incompatible intermediate raw root")
        states.append(new)
        old = new
    return tuple(states)


def first_wrong_mapping(states, original_state_at):
    """Return the first transition from a canonical directory to a different directory."""
    for i, claimed in enumerate(states):
        expected = original_state_at(claimed.size)
        require(expected.size == claimed.size and expected.raw == claimed.raw, "inconsistent original reference")
        if expected.mapping != claimed.mapping:
            require(i > 0, "different trusted genesis")
            return i-1
    return None


def first_divergence(left, right):
    """Locate a group with equal start and unequal directory end for aligned, checked claims."""
    require(len(left) == len(right) and left and left[0] == right[0], "unrelated initial states or schedules")
    first = None
    for i, (a, b) in enumerate(zip(left, right, strict=True)):
        require(a.size == b.size and a.raw == b.raw, "different authenticated raw boundaries")
        if first is None and a.mapping != b.mapping:
            first = i-1
    return first
