"""Check compulsory old tail receipts against a jointly authenticated tape frontier."""

from bisect import bisect_left
from hashlib import sha256
import json

import check_selective_raw as raw
from coarse_rank_summaries import SummaryProfile, SummaryTape, read
from cold_fifo_witness import SourceTrace
from linear_belt import Topology


def joint_frontier(store, pin, positions):
    positions = sorted(positions)
    topology = Topology(pin.items)
    siblings, leaves = {}, {}

    def open_nodes(node, lo, hi):
        if lo == hi:
            siblings[node.start, node.count] = store.hash_node_linear(node, topology)
        elif node.count == 1:
            assert hi == lo+1 and positions[lo] == node.start
            leaves[node.start] = store.items[node.start]
        else:
            left, right = topology.children(node)
            mid = bisect_left(positions, right.start, lo, hi)
            open_nodes(left, lo, mid)
            open_nodes(right, mid, hi)

    open_nodes(topology.root, 0, len(positions))
    domains, public = store.domains, Topology(pin.items)
    used = set()

    def rebuild(node):
        key = node.start, node.count
        if key in siblings:
            used.add(key)
            return siblings[key]
        if node.count == 1:
            return domains.leaf(leaves[node.start])
        left, right = public.children(node)
        return domains.join(rebuild(left), rebuild(right))

    assert rebuild(public.root) == pin.root and used == set(siblings) and set(leaves) == set(positions)
    return siblings


def separated_history(tape, first_depth, gap):
    p, group = tape.p, tape.p.group
    source = SourceTrace(raw.example_suite(threshold=2))
    empty = raw.encode_record([])
    rows = []

    def append(keys=()):
        for slot, ordinal in source.admit(keys, False):
            assert ordinal == len(rows)
            tape.append(slot)
            rows.append(slot)

    def pad(n):
        for _ in range(n):
            source.replay.append(empty)
        append()
        assert rows[-n:] == [1]*n

    target = p.radix**(p.depth-first_depth)
    depths = list(range(p.depth-1, first_depth-1, -1))
    decoys = {j: target+p.radix**(p.depth-j-1) for j in depths}
    append(range(2, max(decoys.values())+1))
    assert tape.positions.slots == max(decoys.values())+1
    append([target])
    assert rows[-2:] == [1, target]
    latest = len(rows)-1
    terminals = {}
    for depth in depths:
        prefix, other = p.prefix(target, depth), decoys[depth]
        assert p.prefix(other, depth) == prefix and p.prefix(other, depth+1) != p.prefix(target, depth+1)
        assert p.prefix(1, depth) != prefix
        pad(gap)
        append([other])
        if tape.positions.count(depth, prefix) % group == 0:
            append([other])
        assert rows[-2:] == [1, other] and tape.positions.count(depth, prefix) % group
        terminals[depth] = len(rows)-1
    pins = []
    for cut in (7*p.limit//8, 15*p.limit//16, 31*p.limit//32):
        assert cut > len(rows)
        pad(cut-len(rows))
        pins.append(tape.pin())
    tape.detach()
    return rows, source, target, latest, terminals, pins


def case(width, bits, group, first_depth, gap):
    p = SummaryProfile(sha256(b'separated terminal receipts').digest(), width, bits, group, 2, 2)
    tape = SummaryTape(p)
    rows, source, target, latest, terminals, pins = separated_history(tape, first_depth, gap)
    ell = gap.bit_length()-1
    cuts = []
    for pin in pins:
        lookup = tape.prove(pin, target)
        assert read(p, pin, target, lookup) == latest
        compulsory = set()
        for depth, ordinal in terminals.items():
            opened = lookup.levels[depth].tail.posting
            assert opened.entry.fields[0] == ordinal
            assert ordinal == max(i for i in range(pin.rows) if p.prefix(rows[i], depth) == p.prefix(target, depth))
            compulsory.add(opened.position)
        assert len(compulsory) == len(terminals)
        positions = sorted(compulsory)
        assert all(b-a >= gap for a, b in zip(positions, positions[1:]))
        l = (pin.items+1).bit_length()-1
        first_peak = 1 << (l-1+(((pin.items+1) >> (l-1)) & 1))
        assert max(positions) < first_peak and first_peak >= (pin.items+1)//4
        required = joint_frontier(tape.store, pin, compulsory)
        blocks = {pos >> ell for pos in positions}
        assert len(blocks) == len(terminals)
        for pos in positions:
            for level in range(ell):
                assert (((pos >> level) ^ 1) << level, 1 << level) in required
        all_positions = {lookup.posting.position}
        for step in lookup.levels:
            if step.closed:
                all_positions.add(step.closed.anchor.position)
            if step.tail:
                all_positions.add(step.tail.posting.position)
        joint = joint_frontier(tape.store, pin, all_positions)
        extras = len(all_positions-compulsory)
        assert len(required) >= len(compulsory)*ell and len(joint)+extras >= len(required)
        assert len(joint) == len(set(joint.values()))
        cuts.append(dict(rows=pin.rows, tape_items=pin.items, first_peak=first_peak, positions=positions,
                         compulsory_hashes=len(required), compulsory_floor=len(compulsory)*ell,
                         extra_leaves=extras, full_joint_hashes=len(joint)))
    return dict(width=width, digit_bits=bits, group=group, first_depth=first_depth,
                gap_rows=gap, queried_slot=target, raw_records=source.replay.raw.count, cuts=cuts)


if __name__ == '__main__':
    cases = [case(*geometry) for geometry in ((11,2,4,3,32), (12,2,8,2,64), (12,1,8,6,64))]
    print(json.dumps(dict(cases=cases, timing_run=False, full_sota_confirmed=False), indent=2))
