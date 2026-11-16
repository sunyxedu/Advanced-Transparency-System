#!/usr/bin/env python3
"""Independent finite tree/journal checks and optional old public fixtures."""

import argparse
from collections import Counter
import json
from pathlib import Path

import approval_journal as journal
import dyadic_key_blocks as blocks


def fold(leaves, join=journal.join):
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves)-1).bit_length()-1)
    return join(fold(leaves[:split], join), fold(leaves[split:], join))


def path(leaves, i):
    if len(leaves) == 1:
        return []
    split = 1 << ((len(leaves)-1).bit_length()-1)
    if i < split:
        return path(leaves[:split], i)+[fold(leaves[split:]).hex()]
    return path(leaves[split:], i-split)+[fold(leaves[:split]).hex()]


def exercise(counts):
    context, issuer = 'primitive-fixture', 'issuer/0'
    log = journal.Journal(context, issuer)
    leaves = []
    for e in range(1, 66):
        message = None if e % 4 == 0 else bytes(range(e))
        assert log.append(message) == e
        leaves.append(journal.leaf_hash(context, issuer, e, message))
        assert log.subtree(0, e) == fold(leaves)
        counts['independent_journal_roots'] += 1
        for i in range(e):
            assert log.proof(i, e) == path(leaves, i)
            counts['independent_journal_paths'] += 1

    for r in range(6):
        tree = blocks.Block(context, issuer, r)
        for _ in range(1 << r):
            tree.append()
        leaves = []
        for i, seed in enumerate(tree.seeds):
            secret, public = blocks.expand(context, issuer, r, i, seed)
            message = journal.digest('check-message', r, i)
            sig = journal.sign_once(secret, message)
            assert journal.verify_ots(public, message, sig)
            assert not journal.verify_ots(public, bytes(x ^ 255 for x in message), sig)
            identifier = journal.key_id(context, issuer, blocks.key_name(r, i), public)
            leaves.append(blocks.leaf(context, issuer, r, i, identifier))
            counts['seed_expansions_and_one_time_signatures'] += 1
        levels = [leaves]
        for h in range(1, r+1):
            previous = levels[-1]
            levels.append([blocks.join(context, issuer, r, h, i//2,
                                       previous[i], previous[i+1])
                           for i in range(0, len(previous), 2)])
        assert tree.levels == levels and tree.root() == levels[-1][0].hex()
        counts['independent_data_tree_roots'] += 1
        for i in range(1 << r):
            assert tree.proof(i) == [levels[h][(i >> h) ^ 1].hex() for h in range(r)]
            counts['independent_data_tree_paths'] += 1


def legacy_fixtures(filename, counts):
    def forbidden(*args, **kwargs):
        raise AssertionError('detached verification used a signer or archive')

    old = journal.Journal, blocks.Block, blocks.expand
    journal.Journal = blocks.Block = blocks.expand = forbidden
    try:
        for fixture in json.loads(Path(filename).read_text()):
            pin, e, packet = fixture['pin'], fixture['attempt'], fixture['packet']
            message = bytes.fromhex(fixture['message'])
            assert blocks.verify(pin, message, e, packet)
            assert not blocks.verify(pin, message+b'wrong', e, packet)
            counts['preserved_public_packets_without_private_state'] += 1
    finally:
        journal.Journal, blocks.Block, blocks.expand = old


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--legacy-fixtures', type=Path)
    args = parser.parse_args()
    counts = Counter()
    exercise(counts)
    if args.legacy_fixtures:
        legacy_fixtures(args.legacy_fixtures, counts)
    print(json.dumps(dict(passed=True, counts=counts, timing_run=False,
                         concrete_pq_security_claim=False), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
