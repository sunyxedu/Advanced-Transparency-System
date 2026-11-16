#!/usr/bin/env python3
"""Bulk conversion, old-pin retention, continued updates, and geometric ledgers."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import random

import cached_selective_index as index
from check_cached_selective_index import image, semantic
import selective_index_rebuild as rebuild


CONTEXT = sha256(b'selective-index-bulk-rebuild-fixtures').digest()


def failed(role, p, claim, tokens, counts, fault=None):
    old, work = semantic(role), Counter()
    assert rebuild.audit_rebuild(role, p, claim, iter(tokens), work, fault) is None
    assert semantic(role) == old and role.pending is None and not role.poisoned
    assert work['rebuild_rejected_claims'] == 1
    assert all(value == 0 for key, value in work.items() if key.startswith('rebuild_live_'))
    counts['failed_conversions_preserve_old_role'] += 1


def role_bound(role):
    p, D, h = role.p, role.slots, role.pin.height
    upper = [n for n in role.nodes if type(n) is not index.Leaf]
    leaves = [n for n in role.nodes if type(n) is index.Leaf]
    assert len(upper) <= h+sum((max(1,D)-1)//p.spans[level] for level in range(1,h+1))
    assert len(leaves) <= max(1,(D+p.block_size-1)//p.block_size)
    assert all(n.store is None for n in leaves)
    for node in upper:
        assert len(node.pending.pages.live) == len(node.directory.pages.live) == 2
        assert node.pending.order.count <= 2*p.b*p.t
        node.queues.audit(node.pending.handles.values(), lambda slot:
            (node.pending.values[slot].key-node.lo)//(node.span//p.b))
    return len(upper), len(leaves)


def convert(writer, role, cut, generation, expected, counts):
    p = rebuild.next_profile(writer.p, cut, generation)
    old, old_image = semantic(role), image(writer)
    wwork, rwork = Counter(), Counter()
    new, claim = rebuild.build_writer(writer, p, wwork)
    tokens = tuple(rebuild.evidence(writer))  # Mutation fixture, not role staging.
    other = rebuild.audit_rebuild(role, p, claim, iter(tokens), rwork)
    independent = rebuild.audit_rebuild(role, p, claim, rebuild.evidence(writer), Counter())
    assert other is not None and independent is not None
    assert semantic(role) == old and image(writer) == old_image == expected
    assert new.pin == other.pin == independent.pin
    assert image(new) == expected
    assert (new.rows, new.slots) == (writer.rows, writer.slots)
    upper, leaves = role_bound(other)
    assert rwork['rebuild_bulk_leaves'] == writer.slots
    assert rwork['rebuild_bulk_branches'] <= max(0,2*writer.slots-1)
    assert rwork['rebuild_scanned_bottom_slots'] <= max(1,2*writer.slots)
    assert rwork['rebuild_merge_emits'] <= writer.slots*writer.pin.height
    assert rwork['rebuild_max_source_hash_frames'] <= writer.p.cut+1
    assert rwork['rebuild_max_destination_hash_frames'] <= p.cut+1
    assert rwork['rebuild_bulk_upper_nodes'] == upper
    assert rwork['rebuild_bulk_blocks'] == leaves
    for node in new.nodes:
        if type(node) is index.Leaf:
            assert len(node.store.versions) == 1
        else:
            assert not node.pending.keys and node.pending.order.count == 0
            assert node.highwater == new.rows
    bad_claims = [replace(claim, before=replace(claim.before, rows=claim.before.rows+1)),
        replace(claim, after=replace(claim.after, rows=claim.after.rows+1)),
        replace(claim, after=replace(claim.after, root=replace(claim.after.root, root=bytes(p.digest_bytes))))]
    for bad in bad_claims:
        failed(role,p,bad,tokens,counts)
    for bad in (tokens[:-1],tokens+(None,),()):
        failed(role,p,claim,bad,counts)
    # The last old leaf can fail only after earlier candidate output was consumed.
    offset = len(tokens)-1
    bad_value = 0 if tokens[offset] is None else None
    failed(role,p,claim,tokens[:offset]+(bad_value,),counts)
    failed(role,role.p,claim,tokens,counts)
    for fault in ('after_leaf','after_tree','after_stream'):
        failed(role,p,claim,tokens,counts,fault)
    counts['successful_conversions'] += 1
    counts['independent_role_agreements'] += 2
    counts['imported_ordinals'] += writer.slots
    counts['bulk_hash_calls'] += rwork['hash_calls']
    counts['bulk_hash_input_bytes'] += rwork['hash_input_bytes']
    return new,other


def queries(archive, pins, counts):
    for pin, expected in pins:
        for slot in range(len(expected)+2):
            proof = archive.prove(pin,slot)
            ok,value = index.verify(archive.p,pin,slot,proof)
            assert ok and value == expected.get(slot)
            counts['detached_historical_queries'] += 1


def fixture(b,t,cut,counts):
    p = index.Profile(CONTEXT,b,t,cut)
    writer,role = index.Writer(p),index.Auditor(p)
    expected, pins, archives = {},[(writer.pin,{})],[]
    minimum = (4*b*t).bit_length()-1
    generation = 0

    def migrate(new_cut):
        nonlocal writer,role,pins,generation
        generation += 1
        new,other = convert(writer,role,new_cut,generation,expected,counts)
        archives.append((writer.detach(),pins))
        writer,role,pins = new,other,[(new.pin,expected.copy())]

    migrate(minimum)  # Empty image.
    distinct = max(83,3*(1 << minimum)+5)
    rng = random.Random(315+b+11*t)
    sequence = list(range(distinct))+list(reversed(range(distinct)))
    sequence += [rng.randrange(distinct) for _ in range(distinct)]
    sequence += list(range(distinct,distinct+23))
    for row,slot in enumerate(sequence):
        packet = writer.append(slot)
        assert role.advance(slot,packet)
        expected[slot] = row
        if row < 4 or row%23 == 0 or row+1 == len(sequence):
            pins.append((writer.pin,expected.copy()))
        if row in (0,distinct-1,2*distinct,3*distinct-1):
            migrate(minimum+((row+1)%3))
        if row%13 == 0:
            assert image(writer) == expected
            role_bound(role)
            counts['continued_images_and_geometry'] += 1
    archives.append((writer.detach(),pins))
    for archive,old_pins in archives:
        queries(archive,old_pins,counts)
    return {'B':b,'t':t,'initial_cut':cut,'rows':len(sequence),'slots':len(expected),
            'conversions':generation,'layout_archives':len(archives)}


def scheduled(counts):
    p = index.Profile(CONTEXT,2,1,1)
    writer,role = index.Writer(p),index.Auditor(p)
    expected, mass, generations, thresholds, pins, archives = {},0,0,[],[(writer.pin,{})],[]
    # Every new slot is followed by a repeat, so trigger checking is per allocation.
    for distinct in range(1,301):
        for slot in (distinct-1,0):
            packet = writer.append(slot)
            assert role.advance(slot,packet)
            expected[slot] = packet.before.rows
            if slot == distinct-1 and packet.after.slots != packet.before.slots:
                cut = rebuild.due_cut(writer.p,writer.slots,2)
                if cut is not None:
                    generations += 1
                    new,other = convert(writer,role,cut,generations,expected,counts)
                    mass += writer.slots
                    thresholds.append(writer.slots)
                    pins.append((writer.pin,expected.copy()))
                    archives.append((writer.detach(),pins))
                    writer,role,pins = new,other,[(new.pin,expected.copy())]
            if writer.rows%29 == 0:
                pins.append((writer.pin,expected.copy()))
    assert mass < 2*writer.slots
    assert all(D & (D-1) == 0 for D in thresholds)
    assert len(thresholds) >= 4
    assert image(writer) == expected
    pins.append((writer.pin,expected.copy()))
    archives.append((writer.detach(),pins))
    for archive,old_pins in archives:
        queries(archive,old_pins,counts)
    return {'thresholds':thresholds,'total_imported_slots':mass,'final_slots':len(expected),
            'archive_count':len(archives),'final_cut':writer.p.cut,'exponent':2}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path)
    args = parser.parse_args()
    counts = Counter()
    profiles = [fixture(*p,counts) for p in ((2,1,1),(4,1,2),(4,2,2),(2,4,1))]
    schedule = scheduled(counts)
    result = {'kind':'exact index conversion and amortized counters; no source or timing claim',
              'profiles':profiles,'schedule':schedule,'counts':dict(counts),'passed':True}
    text = json.dumps(result,indent=2,sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(text)
    print(text,end='')


if __name__ == '__main__':
    main()
