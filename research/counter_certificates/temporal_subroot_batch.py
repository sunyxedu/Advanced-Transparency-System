"""Share the exact shard frontier and historical adjacency facts across old key queries."""

from bisect import bisect_left
from hashlib import sha256

import birth_predecessors as ordered
import external_prefix_caps as caps
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from temporal_subroot_history import hashed, history_packet, history_read, leaf_query, read_slot, value
from vindex_history import digest


def partition(descriptors, slots, width, shards):
    require(len(descriptors) == len(slots) and all(type(i) is int and 0 <= i < width for i in slots),
            "incorrect stable location list")
    out = {}
    for desc, index in zip(descriptors, slots, strict=True):
        out.setdefault((desc[0], index // (width // shards)), set()).add(index)
    return sorted((d, s, sorted(v)) for (d, s), v in out.items())


def visit(ids, a, b, node, outside, leaf, branch, children, first=0, stop=None):
    if stop is None:
        stop = len(ids)
    if first == stop:
        return outside(node)
    if b - a == 1:
        require(stop == first + 1 and ids[first] == a, "wrong multiproof leaf")
        return leaf(a, node)
    mid = (a + b) // 2
    i = bisect_left(ids, mid, first, stop)
    x, y = children(node)
    return branch(visit(ids, a, mid, x, outside, leaf, branch, children, first, i),
                  visit(ids, mid, b, y, outside, leaf, branch, children, i, stop))


def fact_key(desc, index, actual_key):
    date, key, at, lo, hi, last = desc
    return (date, index, "range", lo, hi, last) if key == actual_key else (date, index, "gap", at)


def build(c, sizes, descriptors):
    slots = [c.slot[ordered.at(c.by_name, key, at)] for _, key, at, _, _, _ in descriptors]
    partitions = partition(descriptors, slots, c.width, c.shards)
    size = c.width // c.shards
    rows, grants = {}, []
    for date, shard, ids in partitions:
        cut, start, nodes = c.snapshots[date]
        require(cut == sizes[date], "source/shard date mismatch")
        proofs, fields = [], []
        def note(i, n):
            require(n.row.index == i, "unstable slot location")
            rows[date, i] = n.row
            fields.append(n.row.wire())
        visit(ids, shard * size, (shard + 1) * size, nodes[shard], lambda n: proofs.append(n.root),
              note, lambda a, b: None, lambda n: (n.left, n.right))
        slot = start + shard
        grants.append([slot, history_packet(c.ledger_heads[date], slot, slot + 1, False), fields, proofs])
    facts = {}
    for desc, i in zip(descriptors, slots, strict=True):
        date, key, at, lo, hi, last = desc
        row = rows[date, i]
        fact = fact_key(desc, i, row.key)
        if fact not in facts:
            facts[fact] = leaf_query(row, c.body_by_gap, key, at, lo, hi, last)
    return [slots, grants, list(facts.values())]


def read(pins, sizes, descriptors, wire):
    first = next(iter(pins.values()))
    slots, grants, statements = wire
    pieces = partition(descriptors, slots, first.width, first.shards)
    require(len(pieces) == len(grants), "missing or surplus shard grant")
    size = first.width // first.shards
    rows = {}
    hidden_count = 0
    for (date, shard, ids), (lease, path, fields, hidden) in zip(pieces, grants, strict=True):
        pin = pins[date]
        require((pin.context, pin.width, pin.shards) == (first.context, first.width, first.shards)
                and type(lease) is int and 0 <= lease < pin.licences and len(ids) == len(fields)
                and all(map(digest, hidden)), "incorrect dated shard proof")
        hidden_count += len(hidden)
        opaque = iter(hidden)
        body = dict(zip(ids, fields, strict=True))
        def finish(i, _):
            require(body[i][0] == i, "different stable row index")
            rows[date, i] = body[i]
            return hashed(b"TSHslot1", body[i])
        def next_hidden(_):
            h = next(opaque, None)
            require(h is not None, "missing shard subtree")
            return h
        root = visit(ids, shard * size, (shard + 1) * size, None, next_hidden, finish,
                     lambda x, y: sha256(b"TSHfork1" + x + y).digest(), lambda _: (None, None))
        require(next(opaque, None) is None, "unused shard subtree")
        record = caps.encode([b"TSHlic01", pin.context, pin.width, pin.shards, date, sizes[date], shard, root])
        require(history_read(pin.root, lease, lease + 1, False, path) == ((lease, TreeHash.leaf(record)),),
                "different source-authorized shard")
    cursor = iter(statements)
    checked, upper, answers = {}, {}, {}
    gaps = 0
    for desc, i in zip(descriptors, slots, strict=True):
        date, key, at, lo, hi, last = desc
        row = rows[date, i]
        require(0 <= lo <= hi <= at <= sizes[date] and 0 <= row[2] <= at
                and type(key) is int and 0 <= key < 1 << 256 and type(last) is bool, "invalid old query")
        who = value(row[1])
        fact = fact_key(desc, i, who)
        if fact not in checked:
            item = next(cursor, None)
            require(item is not None, "missing shared historical statement")
            tape, successor = item
            checked[fact] = read_slot(first.width, row, key, at, lo, hi, last, tape, successor)
            if who != key:
                upper[fact] = value(successor)
        if who != key:
            require((who is None or who < key) and (upper[fact] is None or key < upper[fact]),
                    "different query outside the shared historical gap")
            gaps += 1
        answers[desc] = checked[fact]
    stop = object()
    require(next(cursor, stop) is stop, "unused shared historical statement")
    return answers, dict(historical_gap_openings=gaps, shared_facts=len(checked), unique_slot_rows=len(rows),
                         opened_shards=len(grants), hidden_spatial_digests=hidden_count)
