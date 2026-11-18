"""Locate the unavoidable historical leaves inside disjoint completed-batch subtrees."""

import argparse
from hashlib import sha256
import json

from certified_rank_pages import Pages, Profile, read
from check_coarse_rank_separated import separated_history
from coarse_rank_catalog import number
from rank_page_batches import Block, Ed25519, MLDSA44
from rank_page_cover import Cover


def statement(pin):
    return sha256(number(pin.rows)+number(pin.slots)+number(pin.items)+pin.root).digest()


def case(width, bits, group, first_depth, gap, batch, scheme):
    keys = [scheme.new_key() for _ in range(4)]
    p = Profile(sha256(b'separated historical pages').digest(), width, bits, group, 2, 2,
                batch, scheme, [public for public, _ in keys], mixed=True)
    blocks, pins_by_row = {}, {}

    def certificate(i):
        return Block(i, tape.tape.blocks[i].manager.root, tuple(blocks[i]))

    tape = Pages(p, certificate=certificate)
    rows, source, target, last, terminals, pins = separated_history(tape, first_depth, gap)
    for pin in pins:
        pins_by_row[pin.rows] = pin, []
    for member, (_, private) in enumerate(keys[:3]):
        def sign(index, root):
            assert root == tape.tape.blocks[index].manager.root
            signature = scheme.sign(private, p.policy.block_message(index, root))
            blocks.setdefault(index, []).append((member, signature))

        replay = Pages(p, False, on_closed=sign)
        for i, slot in enumerate(rows, 1):
            replay.append(slot)
            if i in pins_by_row:
                original, votes = pins_by_row[i]
                assert replay.pin() == original
                votes.append((member, scheme.sign(private, p.policy.checkpoint_message(statement(original)))))
    if not p.policy.uses_auxiliary:
        assert not blocks
    cuts = []
    for pin in pins:
        p.policy.authenticate(p.policy.checkpoint_message(statement(pin)), tuple(pins_by_row[pin.rows][1]))
        proof = tape.prove(pin, target)
        assert read(p, pin, target, proof) == last
        compulsory = []
        for depth, ordinal in terminals.items():
            item = proof.levels[depth].tail.posting
            assert item.entry.fields[0] == ordinal
            assert ordinal == max(i for i in range(pin.rows) if p.prefix(rows[i], depth) == p.prefix(target, depth))
            compulsory.append(item.position//batch)
        compulsory = tuple(sorted(compulsory))
        count = pin.items//batch
        ell = (gap//batch).bit_length()-1
        cells = {i >> ell for i in compulsory}
        assert len(cells) == len(compulsory) and all((cell+1) << ell <= count for cell in cells)
        assert all(j-i >= gap//batch for i, j in zip(compulsory, compulsory[1:]))
        cut = tape.tape.directory.at(count)
        max_price = (count.bit_length()+1)*32
        needed = Cover(count, compulsory, 32, max_price)
        hidden = {}

        def reveal(start, size):
            hidden[start, size] = cut.subroot(start, size)

        needed.traverse(lambda i: None, reveal, lambda left, right: None)
        for i in compulsory:
            for h in range(ell):
                assert (((i >> h)^1) << h, 1 << h) in hidden
        pairs, data = proof.certificates.batches, proof.certificates.authentication
        targets = tuple(i for i, _ in pairs)
        assert set(compulsory) <= set(targets)
        all_hash = Cover(count, targets, 32, max_price)
        all_hash.verify(p.policy.directory_domain, proof.roots.directory, dict(pairs), all_hash.siblings(cut))
        assert all_hash.cost//32+len(targets)-len(compulsory) >= len(hidden) >= ell*len(compulsory)
        plan = Cover(count, targets, 32, p.policy.certificate_bytes)
        lower = len(compulsory)*min(p.policy.certificate_bytes, 32*ell)
        assert len(data) == plan.cost and 32*len(pairs)+len(data) >= lower
        if not p.policy.uses_auxiliary:
            assert not plan.signed and len(data) == all_hash.cost
        cuts.append(dict(rows=pin.rows, completed_batches=count, compulsory_batches=compulsory,
                         cell_height=ell, disjoint_siblings=len(compulsory)*ell, compulsory_hashes=len(hidden),
                         all_query_batches=len(targets), all_hash_proof_bytes=all_hash.cost,
                         independent_signatures=3*len(plan.signed), mixed_auth_bytes=len(data),
                         common_root_bytes=32*len(pairs), mixed_lower_bound_bytes=lower))
    return dict(raw_records=source.replay.raw.count, batch_size=batch, gap_rows=gap, cuts=cuts)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--ml-dsa', action='store_true')
    scheme = MLDSA44() if parser.parse_args().ml_dsa else Ed25519()
    results = [case(*geometry, scheme) for geometry in ((11,2,4,3,32,4), (12,2,8,2,64,8), (12,1,8,6,64,4))]
    print(json.dumps(dict(scheme=scheme.name.decode(), cases=results, timing_run=False), indent=2))
