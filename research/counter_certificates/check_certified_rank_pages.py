"""Compare original rank-page proofs to a chronological scan after later appends."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from random import Random

from certified_rank_pages import Pages, Profile, read
from check_rank_page_batches import rejects
from rank_page_batches import Block, Ed25519, MLDSA44


def check(scheme):
    keys = [scheme.new_key() for _ in range(4)]
    p = Profile(sha256(b'direct rank pages').digest(),9,3,4,2,2,32,scheme,[k for k,_ in keys])
    votes = [[] for _ in keys]
    roles = []
    for i, (_, private) in enumerate(keys):
        def approve(index, root, who=i, key=private):
            assert index == len(votes[who])
            votes[who].append((root,scheme.sign(key,p.policy.block_message(index,root))))
        roles.append(Pages(p,False,on_closed=approve))
    certs = []
    writer = Pages(p,certificate=lambda i: certs[i])
    rng, rows, cuts, counters = Random(217), [], [], Counter()
    for i in range(245):
        slots = writer.positions.slots
        slot = slots if i%4 == 0 else (0 if i%3 else rng.randrange(slots))
        rows.append(slot)
        writer.append(slot)
        for role in roles:
            role.append(slot)
            assert role.pin() == writer.pin()
        if i<10 or i%11 == 0 or i == 244:
            cuts.append(writer.pin())
    for i in range(len(votes[0])):
        root = votes[0][i][0]
        assert all(v[i][0] == root for v in votes)
        certs.append(Block(i,root,tuple((who,log[i][1]) for who,log in enumerate(votes) if who != i%4)))
    assert all(r.facts is None and r.posts is None and r.by_slot is None for r in roles)
    writer.detach()
    for pin in cuts:
        for slot in sorted({0,pin.slots//2,pin.slots-1}):
            got = writer.prove(pin,slot)
            latest = max(i for i in range(pin.rows) if rows[i] == slot)
            assert read(p,pin,slot,got) == latest
            counters['original_queries'] += 1
            counters['different_batch_votesets_used'] += len(got.certificates)
            for d, step in enumerate(got.levels):
                if step.tail:
                    counters['terminal_vectors'] += 1
                if step.dense:
                    counters['dense_pages'] += 1
                for bounds in step.catalogs:
                    counters['sorted_pages'] += len(bounds.chunks)
                    if bounds.chunks and counters['wrong_logical_coordinate'] < 8:
                        obj = bounds.chunks[0].entry
                        bad = replace(bounds.chunks[0],entry=replace(obj,fields=(*obj.fields[:-1],obj.fields[-1]+1)))
                        changed = replace(bounds,chunks=(bad,*bounds.chunks[1:]))
                        cats = tuple(changed if b is bounds else b for b in step.catalogs)
                        levels = list(got.levels)
                        levels[d] = replace(step,catalogs=cats)
                        counters['wrong_logical_coordinate'] += rejects(lambda: read(p,pin,slot,replace(got,levels=tuple(levels))))
            if got.certificates and counters['missing_certificate'] < 8:
                counters['missing_certificate'] += rejects(lambda: read(p,pin,slot,replace(got,certificates=got.certificates[1:])))
            if pin != cuts[-1]:
                newer = writer.prove(cuts[-1],slot)
                counters['future_original_cut'] += rejects(lambda: read(p,pin,slot,newer))
    assert counters['dense_pages'] and counters['sorted_pages'] and counters['terminal_vectors']
    return dict(scheme=scheme.name.decode(), original_cuts=len(cuts), rows=len(rows), facts=writer.tape.count,
                complete_batches=len(certs), independent_row_states=4*len(rows), counts=dict(counters), timing_run=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--ml-dsa', action='store_true')
    print(json.dumps(check(MLDSA44() if parser.parse_args().ml_dsa else Ed25519()), indent=2))
