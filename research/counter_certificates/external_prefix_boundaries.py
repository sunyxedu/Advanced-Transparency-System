"""Bind every group endpoint to one raw RFC history and localize a directory disagreement."""

import checkpoint_service as service
from checkpoint_manifest import starting_peaks
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
import rfc_source_batch as rfc
from vindex_history import digest


def state_digest(context, state):
    return caps.hashed(b"CAPLOGS1", context, state.encode())


def raw_pieces(tree, start, stop):
    pieces = []
    for width in rfc.aligned_widths(start, stop):
        pieces.append(tree.subroot(start, width))
        start += width
    return pieces


def append_pieces(stack, old, new, pieces):
    widths = rfc.aligned_widths(old.size, new.size)
    require(type(pieces) is list and len(pieces) == len(widths) and all(map(digest, pieces)),
            "incorrect raw boundary frontier")
    for width, node in zip(widths, pieces, strict=True):
        rfc.push_aligned(stack, width, node)
    require(rfc.fold(tuple(h for _,h in stack)) == new.raw, "incompatible intermediate raw root")


def evidence(headers, states, tree, *, provisional=False):
    span = caps.cover_span(headers, provisional=provisional)
    old = states[span.lo]
    cut = tree.at(states[span.hi].size)
    rows = []
    for header in headers:
        new = states[header.span.hi]
        rows.append([new.encode(), raw_pieces(cut, old.size, new.size)])
        old = new
    return caps.encode([states[0].encode(), rows])


def check(context, headers, packet, *, provisional=False, atom_rows=None, state_type=service.State):
    span = caps.cover_span(headers, provisional=provisional)
    if atom_rows is not None:
        require(type(atom_rows) is int and 0 < atom_rows < 1 << 64, "invalid original block size")
    value = caps.decode(packet)
    require(type(value) is list and len(value) == 2 and type(value[1]) is list
            and len(value[1]) == len(headers), "incomplete raw boundary certificate")
    old = state_type.decode(value[0])
    require(old.size == 0 and old.raw == TreeHash.empty and state_digest(context, old) == span.before,
            "wrong boundary genesis")
    states, stack = [old], []
    for index, (header, row) in enumerate(zip(headers, value[1], strict=True)):
        require(type(row) is list and len(row) == 2 and type(row[1]) is list, "invalid boundary opening")
        new = state_type.decode(row[0])
        require(new.size > old.size and state_digest(context, new) == header.span.after,
                "changed boundary state or non-increasing raw sizes")
        if atom_rows is not None:
            if provisional and index == len(headers)-1:
                require(0 < new.size-old.size < atom_rows, "wrong unfinished raw block")
            else:
                require(new.size == header.span.hi*atom_rows, "wrong complete raw block")
        append_pieces(stack, old, new, row[1])
        states.append(new)
        old = new
    return tuple(states)


def fine_evidence(span, atoms, states, tree):
    old = states[span.lo]
    peaks = starting_peaks(tree, old.size)
    cut = tree.at(states[span.hi].size)
    rows = []
    for atom in atoms:
        new = states[atom.hi]
        rows.append([new.encode(), raw_pieces(cut, old.size, new.size)])
        old = new
    return caps.encode([states[span.lo].encode(), peaks, rows])


def fine_check(context, header, atoms, packet, size_at, *, state_type=service.State):
    """Authenticate the original block boundaries even if two proof covers group them differently."""
    span = header.span
    data = caps.decode(packet)
    require(callable(size_at) and type(data) is list and len(data) == 3 and type(data[1]) is list
            and type(data[2]) is list and len(data[2]) == len(atoms) == span.hi-span.lo,
            "incomplete fine boundary evidence")
    old = state_type.decode(data[0])
    before = state_digest(context, old)
    require(old.size == size_at(span.lo) and before == span.before, "incorrect original group start")
    peaks = data[1]
    require(len(peaks) == old.size.bit_count() and all(map(digest, peaks)) and rfc.fold(peaks) == old.raw,
            "wrong starting raw peaks")
    widths = rfc.aligned_widths(0, old.size)
    stack = list(zip(widths, peaks, strict=True))
    states = [old]
    for i, (atom, row) in enumerate(zip(atoms, data[2], strict=True), span.lo):
        require(atom.lo == i and atom.hi == i+1 and atom.before == before, "unlinked fine boundary")
        require(type(row) is list and len(row) == 2, "malformed original block opening")
        new = state_type.decode(row[0])
        before = state_digest(context, new)
        require(new.size == size_at(i+1) and new.size > old.size and before == atom.after,
                "different original calendar or end state")
        append_pieces(stack, old, new, row[1])
        states.append(new)
        old = new
    require(before == span.after, "wrong final block opening")
    return tuple(states)


def first_wrong_mapping(states, original_state_at):
    """Return the first noncanonical directory state, including any authenticated continuation."""
    for i, claimed in enumerate(states):
        expected = original_state_at(claimed.size)
        require(expected.size == claimed.size and expected.raw == claimed.raw, "inconsistent original reference")
        if expected != claimed:
            require(i > 0, "different trusted genesis")
            return i-1
    return None


def first_divergence(left, right):
    """Locate a group with equal start and unequal directory end for aligned, checked claims."""
    require(len(left) == len(right) and left and left[0] == right[0], "unrelated initial states or schedules")
    first = None
    for i, (a, b) in enumerate(zip(left, right, strict=True)):
        require(a.size == b.size and a.raw == b.raw, "different authenticated raw boundaries")
        if first is None and a != b:
            first = i-1
    return first
