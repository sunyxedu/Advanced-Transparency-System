#!/usr/bin/env python3
"""Check delta archives against independent original-root/array oracles."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256, shake_256
import json
from pathlib import Path
import random

from persistent_node_deltas import (Branch, DeltaVectors, Edge, Profile, Proof,
                                    Snapshot, Tree, Version, verify)


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError('invalid operation accepted')


def vector_cases(counts):
    for d in (2, 3, 4, 8, 16, 32):
        archive = DeltaVectors(d, 16)
        current = [tuple(range(d)), tuple(range(d, 2*d))]
        versions = [archive.create(a) for a in current]
        saved = list(zip(versions, current))
        rng = random.Random(938+d)
        for step in range(7*d+9):
            node = step % 2
            edits = tuple((rng.randrange(d), (step, j)) for j in range(step % (d+2)))
            expected = list(current[node])
            for j, value in edits:
                expected[j] = value
            old = versions[node]
            versions[node] = archive.replace(old, edits)
            current[node] = tuple(expected)
            assert archive.read(versions[node]) == current[node]
            if edits:
                reject(lambda: archive.replace(old, ((0, 'stale'),)))
                counts['stale_vector_rejections'] += 1
            saved.append((versions[node], current[node]))
        reject(lambda: archive.replace(versions[0], ((d, 'out of range'),)))
        reject(lambda: archive.read(Version(object(), 0, 0)))
        reject(lambda: archive.read(replace(versions[0], cursor=-1)))
        archive.detach()
        reject(lambda: archive.replace(versions[0], ((0, 'detached'),)))
        reject(lambda: archive.create(range(d)))
        read_work = Counter()
        rng.shuffle(saved)
        for version, expected in saved:
            assert archive.read(version, read_work) == expected
            counts['detached_vector_versions'] += 1
        f = sum(len(n['changes']) for n in archive.nodes)
        assert archive.work['base_fields'] == 2*d
        assert archive.work['delta_fields'] == f
        assert archive.work['snapshot_fields'] == d*sum(len(n['changes'])//d for n in archive.nodes)
        assert archive.work['snapshot_fields'] <= f
        assert read_work['maximum_delta_tail'] < d
        counts['vector_fixtures'] += 1
        counts['vector_guard_rejections'] += 5


def oracle_digest(d, word_bits, digest_bytes, values, height):
    """Dense recursive rebuild, without Tree, Profile hash methods or archives."""
    context = sha256(b'ats/delta-node-comparator/v1\0'+d.to_bytes(2, 'big')+
                     bytes((word_bits, digest_bytes))).digest()
    prefix, wb = b'ats/delta-node-body/v1\0'+context, word_bits//8

    def walk(level, left):
        if level == 0:
            body = b'\0' if left not in values else b'\1'+values[left].to_bytes(wb, 'big')
            return shake_256(prefix+b'L'+body).digest(digest_bytes)
        step = d**(level-1)
        children = [walk(level-1, left+j*step) for j in range(d)]
        return shake_256(prefix+b'N'+level.to_bytes(wb, 'big')+
                         b''.join(children)).digest(digest_bytes)
    return walk(height, 0)


def batches(d, sparse):
    result = [[], [(0, 123)], [(0, 123)]]
    if sparse:
        result += [[(d*d+1, 927)], [(1, 21), (d*d+1, 928)]]
    else:
        for start in range(1, 74, 5):
            result.append([(i, 123+i) for i in range(start, min(74, start+5))])
    highest = max(i for batch in result for i, _ in batch)
    if not sparse:
        result.append([(i, 1000+i) for i in range(highest+1)])
    rng = random.Random(861+d+int(sparse))
    for step in range(57):
        # Include repeated writes within a publication and no-op final values.
        edits = [(rng.randrange(highest+1), rng.randrange(1, 60000))
                 for _ in range(step % 7)]
        if edits:
            i, value = edits[0]
            edits += [(i, (value+1) % 60000), (i, value)]
        result.append(edits)
    result += [[(0, 54321)], []]
    return result


def mutate_digest(value):
    return bytes((value[0] ^ 1,))+value[1:]


def alter_private_edge(tree, snapshot, index, counts):
    """Keep a parent digest while corrupting its untrusted child pointer."""
    root = snapshot.advice
    if type(root) is not Branch:
        return
    p, version = tree.p, root.version
    node = tree.archive.checked(version)
    child = index//(p.d**(root.level-1)) % p.d
    start = version.cursor//p.d*p.d
    selected = tree.archive.read(version)[child]
    if selected.target is None:
        return
    offset = next((j for j in range(version.cursor-1, start-1, -1)
                   if node['changes'][j][0] == child), None)
    if offset is not None:
        original = node['changes'][offset]
        node['changes'][offset] = (child, Edge(selected.digest, None))
    else:
        offset = version.cursor//p.d
        original = node['snapshots'][offset]
        fields = list(original)
        fields[child] = Edge(selected.digest, None)
        node['snapshots'][offset] = tuple(fields)
    try:
        proof = tree.prove(snapshot, index)
        assert verify(Profile(p.d, p.w, p.digest_bytes), snapshot.pin, index, proof) == (False, None)
        counts['corrupt_private_child_rejections'] += 1
    finally:
        if type(original) is tuple and len(original) == 2 and type(original[0]) is int:
            node['changes'][offset] = original
        else:
            node['snapshots'][offset] = original


def tree_fixture(d, sparse, digest_bytes, counts):
    p, values = Profile(d, 16, digest_bytes), {}
    tree, saved = Tree(p), []
    rng = random.Random(117+d)
    for edits in batches(d, sparse):
        previous_height = tree.height
        for index, value in edits:
            tree.assign(index, value)
            values[index] = value
        snapshot = tree.publish()
        assert snapshot.pin.digest == oracle_digest(d, 16, digest_bytes, values, snapshot.pin.height)
        counts['independent_original_roots'] += 1
        capacity = d**snapshot.pin.height
        queries = set(range(min(5, capacity))) | {capacity-1}
        queries.update(rng.randrange(capacity) for _ in range(5))
        queries.update(list(values)[:3])
        witnesses = {i: tree.prove(snapshot, i) for i in queries}
        saved.append((snapshot, dict(values), witnesses))
        batch = tree.batches[-1]
        ancestors = {(level, index//(d**level)) for index, _ in edits
                     for level in range(1, snapshot.pin.height+1)}
        ancestors.update((level, 0) for level in range(previous_height+1, snapshot.pin.height+1))
        assert batch['visits'] == len(ancestors)
        touched = len({index for index, _ in edits})
        path_bound = sum(min(touched, (tree.used+d**level-1)//(d**level))
                         for level in range(1, snapshot.pin.height+1))
        assert batch['visits'] <= path_bound+batch['height_growth']
        assert batch['marking_probes'] <= batch['touched']+batch['visits']
        assert batch['changed_headers'] <= batch['visits']
        assert batch['changed_fields'] <= batch['touched']+batch['visits']+batch['height_growth']
        assert batch['changed_fields'] <= batch['changed_leaves']+batch['changed_headers']+batch['height_growth']
        if touched == tree.used and touched > d:
            counts['full_leaf_batch_bounds'] += 1
        counts['batch_edge_and_marking_bounds'] += 1
    # All old answers below must work without the current lookup/editing maps.
    tree.detach()
    reject(lambda: tree.assign(0, 1))
    reject(tree.publish)
    assert all(n['current'] is None for n in tree.archive.nodes)
    counts['discarded_current_states'] += 1
    read_work = Counter()
    for snapshot, expected, before in saved:
        for index, old in before.items():
            proof = tree.prove(snapshot, index, read_work)
            assert proof == old
            v = Profile(d, 16, digest_bytes)
            assert verify(v, snapshot.pin, index, proof) == (True, expected.get(index))
            assert v.work['branch_hash_calls'] == snapshot.pin.height
            branch_bytes = len(b'ats/delta-node-body/v1\0')+32+1+v.word_bytes+d*digest_bytes
            assert v.work['branch_hash_input_bytes'] == snapshot.pin.height*branch_bytes
            counts['detached_original_queries'] += 1
            counts['exact_old_proof_equalities'] += 1
            counts['proof_hash_input_bytes'] += v.work['hash_input_bytes']
            counts['old_absences' if index not in expected else 'old_memberships'] += 1
            wrong_root = replace(snapshot.pin, digest=mutate_digest(snapshot.pin.digest))
            assert verify(v, wrong_root, index, proof) == (False, None)
            bad_value = 1 if proof.value is None else (proof.value+1) % v.limit
            assert verify(v, snapshot.pin, index, replace(proof, value=bad_value)) == (False, None)
            assert verify(v, snapshot.pin, index, replace(proof, value=False)) == (False, None)
            counts['wrong_root_or_value_rejections'] += 3
            if proof.branches:
                altered = list(proof.branches[0])
                altered[0] = mutate_digest(altered[0])
                bad = replace(proof, branches=(tuple(altered),)+proof.branches[1:])
                assert verify(v, snapshot.pin, index, bad) == (False, None)
                assert verify(v, snapshot.pin, index, replace(proof, branches=proof.branches[1:])) == (False, None)
                assert verify(v, snapshot.pin, index, replace(proof, branches=proof.branches+(proof.branches[0],))) == (False, None)
                counts['altered_missing_extra_body_rejections'] += 3
            other = next((j for j in before if expected.get(j) != expected.get(index)), None)
            if other is not None:
                assert verify(v, snapshot.pin, other, proof) == (False, None)
                counts['wrong_route_rejections'] += 1
        if snapshot.pin.height and expected:
            index = next(iter(expected))
            root = snapshot.advice
            bad = replace(snapshot, advice=replace(root, version=replace(root.version, cursor=0)))
            assert verify(p, snapshot.pin, index, tree.prove(bad, index)) == (False, None)
            counts['wrong_private_cursor_rejections'] += 1
            alter_private_edge(tree, snapshot, index, counts)
            assert tree.prove(snapshot, index) == before[index]
    f, a = tree.archive.work['delta_fields'], tree.archive.work['nodes']
    assert tree.archive.work['base_fields'] == d*a
    assert tree.archive.work['snapshot_fields'] <= f
    assert read_work['maximum_delta_tail'] < d
    assert tree.work['scanned_child_fields'] == d*tree.work['ancestor_visits']
    if not sparse:
        assert d*a <= 2*tree.used+d*tree.height
    branch_bytes = len(b'ats/delta-node-body/v1\0')+32+1+p.word_bytes+d*digest_bytes
    assert p.work['branch_hash_input_bytes'] == p.work['branch_hash_calls']*branch_bytes
    literal = d*tree.work['branch_versions']
    fields = sum(tree.archive.work[k] for k in ('base_fields', 'delta_fields', 'snapshot_fields'))
    counts['tree_fixtures'] += 1
    return dict(arity=d, sparse=sparse, word_bits=p.w, digest_bytes=digest_bytes,
                tree=dict(tree.work), archive=dict(tree.archive.work), hashes=dict(p.work),
                old_reads=dict(read_work), literal_full_node_digest_fields=literal,
                snapshot_delta_digest_fields=fields,
                digest_payload_bytes=fields*digest_bytes,
                private_reference_and_cursor_bits_are_additional=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    counts = Counter()
    vector_cases(counts)
    fixtures = [tree_fixture(d, sparse, 48 if d == 3 else 32, counts)
                for d in (2, 3, 4, 8, 16) for sparse in (False, True)]
    for args_ in ((1, 16, 32), (2, 15, 32), (2, 16, 0)):
        reject(lambda: Profile(*args_))
    p = Profile(2, 8, 32)
    tree = Tree(p)
    reject(lambda: tree.assign(-1, 0))
    reject(lambda: tree.assign(p.capacity, 0))
    reject(lambda: tree.assign(0, p.limit))
    reject(lambda: tree.assign(True, 0))
    snap = tree.publish()
    proof = tree.prove(snap, 0)
    assert verify(p, snap.pin, -1, proof) == (False, None)
    assert verify(p, replace(snap.pin, height=p.max_height+1), 0, proof) == (False, None)
    assert verify(Profile(3, 8, 32), snap.pin, 0, proof) == (False, None)
    counts['finite_profile_rejections'] += 10
    sources = [Path(__file__), Path(__file__).with_name('persistent_node_deltas.py')]
    result = dict(counts=dict(counts), fixtures=fixtures,
                  source_sha256={f.name: sha256(f.read_bytes()).hexdigest() for f in sources},
                  all_original_roots_checked=True, current_state_destroyed=True,
                  full_raw_adapter=False, signatures_implemented=False,
                  actual_hash_inputs_counted=True, native_word_ram_implementation=False,
                  performance_measurement=False)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(counts=counts, fixtures=len(fixtures))))


if __name__ == '__main__':
    main()
