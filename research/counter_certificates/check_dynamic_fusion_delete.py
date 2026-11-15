#!/usr/bin/env python3
"""Mixed packed fusion deletion and old authenticated-control checks.

This executes the inverse of PT (2014) fusion-node insertion, including
branch positions shared by different subtrees. The independent trie oracle
is used only after operations. Python emulates fixed-word arithmetic; no
timing, widened buffered-tree implementation or cryptographic claim follows.
"""

import argparse
import ast
from dataclasses import replace
import hashlib
import inspect
import itertools
import json
from pathlib import Path
import random
import textwrap

from check_dynamic_bit_compression import low_mask, lsb
from check_dynamic_fusion_node import (
    AuthenticatedPage, Controls, Node, NodeProfile, check_node, verify,
)


class KeyAccess:
    """Reject traversal and record every full-key access during deletion."""

    def __init__(self, backing):
        self.backing = backing
        self.reads = []
        self.writes = []

    def __getitem__(self, index):
        assert isinstance(index, int)
        self.reads.append(index)
        return self.backing[index]

    def __setitem__(self, index, value):
        assert isinstance(index, int)
        self.writes.append((index, value))
        self.backing[index] = value

    def __iter__(self):
        raise AssertionError('key-array traversal in deletion')


def clone(node):
    result = Node(node.p)
    result.__dict__.update(Controls.from_words(node.p, node.words()).__dict__)
    result.keys = list(node.keys)
    return result


def checked_delete(node, key, counts):
    old_keys, old_words = tuple(node.keys), node.words()
    old_count = node.count
    present = key in old_keys
    parent_bit = None
    if present and old_count > 1:
        row = node.match(key)
        care = ~(node.free >> (row*node.p.row_bits)) & low_mask(node.compression.count)
        h = lsb(care)
        parent_bit = ((node.compression.positions >> (h*node.p.word.c_bits))
                      & low_mask(node.p.word.c_bits))
    access = KeyAccess(node.keys)
    node.keys = access
    try:
        assert node.delete(key) == present
    finally:
        node.keys = access.backing
    assert len(access.reads) == (1 if old_count else 0)
    assert len(access.writes) == (1 if present else 0)
    if present:
        slot = old_keys.index(key)
        assert access.writes == [(slot, None)]
        assert tuple(node.keys) == old_keys[:slot]+(None,)+old_keys[slot+1:]
        counts['deletions'] += 1
        if old_count == 1:
            counts['singleton_deletions'] += 1
            assert node.words() == (0,)*10
        elif node.compression.bits & (1 << parent_bit):
            counts['shared_branch_retained'] += 1
        else:
            counts['last_branch_removed'] += 1
    else:
        assert (node.words(), tuple(node.keys)) == (old_words, old_keys)
        counts['absent_deletions'] += 1
    counts['delete_key_reads'] += len(access.reads)
    counts['delete_key_writes'] += len(access.writes)
    return present


def new_counts():
    return dict(states=0, queries=0, field_reads=0, max_field_reads=0,
                deletions=0, absent_deletions=0, singleton_deletions=0,
                shared_branch_retained=0, last_branch_removed=0,
                delete_key_reads=0, delete_key_writes=0, slot_reuses=0)


def exhaustive_checks():
    p = NodeProfile.make(256, 4)
    pool = [0, 1, 2, 3, 4, 5, 1 << 255, p.word.mask]
    queries = sorted(set(pool+[6, 7, (1 << 255)-1, (1 << 255)+1, p.word.mask-1]))
    counts = new_counts()
    counts['ordered_sets'] = 0
    for size in range(5):
        for order in itertools.permutations(pool, size):
            base = Node(p)
            for rank, key in enumerate(order):
                assert base.insert(key, (3*rank+1) % 4)
            check_node(base, queries, counts)
            counts['ordered_sets'] += 1
            for key in pool+[7]:
                node = clone(base)
                present = checked_delete(node, key, counts)
                check_node(node, queries, counts)
                if present:
                    slot = base.keys.index(key)
                    assert node.insert(key, slot)
                    counts['slot_reuses'] += 1
                    check_node(node, queries, counts)
    assert counts['shared_branch_retained'] and counts['last_branch_removed']
    return counts


def mixed_checks():
    rng = random.Random(0xDE1E7E)
    results = []
    for w, k in [(256, 4), (4096, 8), (65536, 16)]:
        p = NodeProfile.make(w, k)
        node = Node(p)
        counts = new_counts()
        counts.update(word_bits=w, capacity=k, operations=0, captured_controls=0)
        snapshots = []
        free_before = set()
        for step in range(500):
            current = [key for key in node.keys if key is not None]
            if current and (len(current) == k or rng.randrange(3) == 0):
                key = rng.choice(current)
                free_before.add(node.keys.index(key))
                assert checked_delete(node, key, counts)
            elif rng.randrange(5) == 0:
                absent = rng.getrandbits(w)
                while absent in current:
                    absent = rng.getrandbits(w)
                assert not checked_delete(node, absent, counts)
            else:
                key = rng.choice([rng.randrange(4*k), rng.getrandbits(w),
                                  p.word.mask-rng.randrange(4*k)])
                if key in current:
                    assert not node.insert(key)
                else:
                    slot = rng.choice([i for i in range(k) if node.keys[i] is None])
                    assert node.insert(key, slot)
                    if slot in free_before:
                        counts['slot_reuses'] += 1
                        free_before.remove(slot)
            counts['operations'] += 1
            queries = [0, p.word.mask]+current+[rng.getrandbits(w) for _ in range(6)]
            check_node(node, queries, counts)
            if step % 37 == 0:
                snapshots.append((node.words(), tuple(node.keys), queries))
        for key in [x for x in node.keys if x is not None]:
            assert checked_delete(node, key, counts)
            check_node(node, [key, 0, p.word.mask], counts)
        assert node.count == 0
        for words, keys, queries in snapshots:
            old = Node(p)
            old.__dict__.update(Controls.from_words(p, words).__dict__)
            old.keys = list(keys)
            check_node(old, queries, counts)
            counts['captured_controls'] += 1
        results.append(counts)
    return results


class DeletablePage(AuthenticatedPage):
    """Finite adapter only; the four-field rebase is explicitly linear."""

    def erase(self, key):
        if not self.node.count:
            assert not self.node.delete(key)
            return False
        slot = self.node.slot(self.node.match(key))
        if self.node.keys[slot] != key:
            assert not self.node.delete(key)
            return False
        if len(self.archives[-1].cells)-1 == 8:
            self.rebase()
        assert self.node.delete(key)
        self.values[slot] = 0
        archive = self.archives[-1]
        ordinal = len(archive.cells)-1
        self.selectors = ((self.selectors & ~(7 << (3*slot)))
                          | (ordinal << (3*slot)))
        archive.append(slot, 0, self.metadata())
        self.save()
        return True


def authenticated_checks():
    counts = dict(snapshots=0, proof_equalities=0, rejections=0, pages=0,
                  slot_reuses=0, deletions=0, cross_version_rejections=0,
                  cell_hashes=0, control_hashes=0, max_field_reads=0)
    queries = range(34)
    for order in itertools.permutations([0, 1, 2, 3]):
        page = DeletablePage()
        captured = []
        saved = 0

        def capture():
            nonlocal saved
            for snap in page.snapshots[saved:]:
                captured.append((snap, [page.prove(snap, key) for key in queries]))
            saved = len(page.snapshots)

        capture()
        for key, slot in zip(order, [2, 0, 3, 1]):
            page.write(slot, 100+key, key)
            capture()
        for key in order:
            slot = page.node.keys.index(key)
            old = page.snapshots[-1]
            old_proof = page.prove(old, key)
            assert page.erase(key)
            counts['deletions'] += 1
            assert not verify(page.snapshots[-1][1], key, old_proof)
            counts['cross_version_rejections'] += 1
            capture()
            page.write(slot, 200+key, key+16)
            counts['slot_reuses'] += 1
            capture()
        for key in reversed(order):
            assert page.erase(key+16)
            counts['deletions'] += 1
            capture()
        before = (len(page.snapshots), page.node.words(), len(page.archives))
        assert not page.erase(33)
        assert before == (len(page.snapshots), page.node.words(), len(page.archives))
        for snap, original in captured:
            _, version, _, expected = snap
            for key, old_proof in zip(queries, original):
                proof = page.prove(snap, key)
                assert proof == old_proof
                assert proof.answer == expected.get(key) and verify(version, key, proof)
                counts['proof_equalities'] += 1
                counts['max_field_reads'] = max(counts['max_field_reads'], len(proof.fields))
                bad_answer = 999 if proof.answer is None else proof.answer+1
                changed = proof.controls[:-1]+bytes([proof.controls[-1] ^ 1])
                variants = [replace(proof, answer=bad_answer),
                            replace(proof, controls=changed),
                            replace(proof, controls=proof.controls[:-1])]
                if proof.fields:
                    variants += [replace(proof, fields=proof.fields[:-1]),
                                 replace(proof, fields=proof.fields+(proof.fields[-1],))]
                for altered in variants:
                    assert not verify(version, key, altered)
                    counts['rejections'] += 1
        counts['snapshots'] += len(page.snapshots)
        counts['pages'] += len(page.archives)
        counts['cell_hashes'] += page.ledger.calls
        counts['control_hashes'] += page.control_hashes
    return counts


def run():
    tree = ast.parse(textwrap.dedent(inspect.getsource(Node.delete)))
    forbidden = (ast.For, ast.While, ast.ListComp, ast.SetComp,
                 ast.DictComp, ast.GeneratorExp)
    assert not any(isinstance(part, forbidden) for part in ast.walk(tree))
    files = [Path(__file__), Path(inspect.getfile(Node)),
             Path(__file__).with_name('check_dynamic_bit_compression.py')]
    return {'scope': 'prior-art packed deletion and retained exact proofs; no performance test',
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
            'deletion_datapath_has_no_iteration': True,
            'exhaustive': exhaustive_checks(), 'mixed': mixed_checks(),
            'authenticated': authenticated_checks(),
            'limits': ['word arithmetic is emulated, not constant-time Python execution',
                       'no widened control-pool microtree or full buffered-log implementation',
                       'authenticated snapshots use the existing four-field Myers fixture',
                       'no security-parameter, novelty or complete SOTA claim']}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = run()
    if args.output:
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
