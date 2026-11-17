"""Count actual historical proof bytes and verify them against an original pin."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json

from check_coarse_rank_source import check as source_check
from coarse_rank_accelerated import AcceleratedTape
from coarse_rank_summaries import SummaryProfile
from coarse_rank_wire import WireSuite, decode, encode


def packet_cost(p, proof):
    costs = Counter(framing=4)
    pos_bytes = ((p.tape_limit-1).bit_length()+7)//8

    def opening(opened):
        costs['positions'] += pos_bytes
        costs['tape_hashes'] += 32*(len(opened.path)+1)
        if opened.entry.kind == b'V':
            costs['posting_fields'] += 3*p.count_bytes

    def chunk(cell):
        costs['bodies'] += len(cell.body)
        costs['chunk_paths'] += 32*len(cell.siblings)

    for step in proof.levels:
        if step.closed:
            opening(step.closed.anchor)
            if step.closed.dense:
                costs['component_roots'] += 32
                chunk(step.closed.dense[1])
            for _, bounds in step.closed.catalogs:
                costs['component_roots'] += 32
                costs['bounds'] += 2*p.count_bytes
                for cell in bounds.chunks:
                    chunk(cell)
        if step.tail:
            opening(step.tail.posting)
            costs['tail_fields'] += p.depth*(p.count_bytes+p.tail_bytes)
    opening(proof.posting)
    return costs


def rejected(call):
    try:
        call()
    except (ValueError, AssertionError):
        return 1
    raise AssertionError('unexpectedly accepted rank packet')


def fixture(geometry):
    ctx = sha256(b'detached rank bytes').digest()
    p = SummaryProfile(ctx, *geometry)
    other = SummaryProfile(sha256(ctx).digest(), *geometry)
    tape = AcceleratedTape(p, 2, sample_stride=1, seed=13)
    rows, pins = [], []
    for i in range(207):
        slots = tape.positions.slots
        slot = slots if i%5 == 0 else (0 if i%3 else i%slots)
        rows.append(slot)
        tape.append(slot)
        if i < 9 or i%13 == 0 or i == 206:
            pins.append(tape.pin())
    tape.detach()
    counts, costs, sizes = Counter(), Counter(), []
    previous = None
    for pin in pins:
        for slot in sorted({0, pin.slots//2, pin.slots-1}):
            proof = tape.prove(pin, slot)
            packet = encode(p, pin, slot, proof)
            parsed, row = decode(p, pin, slot, packet)
            assert parsed == proof and encode(p, pin, slot, parsed) == packet
            assert row == max(i for i in range(pin.rows) if rows[i] == slot)
            cost = packet_cost(p, proof)
            assert sum(cost.values()) == len(packet)
            sizes.append(len(packet))
            costs.update(cost)
            counts['detached_round_trips'] += 1
            counts['wrong_digest'] += rejected(lambda: decode(p, replace(pin, root=bytes(32)), slot, packet))
            counts['wrong_domain'] += rejected(lambda: decode(other, pin, slot, packet))
            counts['trailing'] += rejected(lambda: decode(p, pin, slot, packet+b'\0'))
            if pin.slots > 1:
                counts['wrong_slot'] += rejected(lambda: decode(p, pin, (slot+1)%pin.slots, packet))
            if slot == 0:
                if previous is not None:
                    counts['wrong_cut'] += rejected(lambda: decode(p, pin, slot, previous))
                previous = packet
            if pin.rows == 1:
                for i in range(len(packet)):
                    counts['truncations'] += rejected(lambda: decode(p, pin, slot, packet[:i]))
                    altered = bytearray(packet)
                    altered[i] ^= 1
                    counts['one_bit_changes'] += rejected(lambda: decode(p, pin, slot, bytes(altered)))
            first = proof.levels[0]
            if first.closed and first.closed.catalogs and not first.closed.dense and not counts['invalid_bounds']:
                anchor = first.closed.anchor
                pos_bytes = ((p.tape_limit-1).bit_length()+7)//8
                offset = 4+pos_bytes+32*(1+len(anchor.path))+32
                altered = bytearray(packet)
                altered[offset:offset+p.count_bytes] = bytes([255])*p.count_bytes
                counts['invalid_bounds'] += rejected(lambda: decode(p, pin, slot, bytes(altered)))
    assert counts['invalid_bounds'] and costs['bodies'] and costs['tail_fields'] and costs['chunk_paths']
    return dict(geometry=geometry, original_cuts=len(pins), counts=dict(counts), total_bytes=dict(costs),
                shortest_bytes=min(sizes), longest_bytes=max(sizes))


def check():
    return dict(cases=[fixture((8,2,4,2,1)), fixture((9,3,8,2,2))],
                full=source_check(True, lambda original: WireSuite(original, retained_every=2, sample_stride=2)),
                timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
