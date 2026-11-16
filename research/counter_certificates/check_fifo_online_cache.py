#!/usr/bin/env python3
"""Exact cache/session accounting and adversarial FIFO proof checks; no timings."""

import argparse
from collections import Counter, OrderedDict
from dataclasses import replace
import json
from pathlib import Path
from random import Random

from fifo_buffer_archive import Profile, Tree, prove_batch, verify_batch
from fifo_online_cache import (Cache, Entry, Mirror, Packet, packet_body_bytes,
                               verify_cached)


def reject(call, counts, name):
    try:
        call()
    except ValueError:
        counts[name] += 1
    else:
        raise AssertionError('accepted '+name)


def same_state(cache, reference):
    _, used, entries = cache.inspect()
    assert entries == tuple(reference.values())
    assert used == sum(e.words for e in reference.values())


def lru_reference(counts):
    p, rng = Profile(), Random(193)
    entries = [Entry(p.digest(b'cache-test/'+bytes([i])), i, 0, i, (), None, size)
               for i, size in enumerate((24, 25, 49, 50, 70, 100, 201, 511))]
    for capacity in (0, 24, 50, 123, 400, 700):
        cache, model = Cache(p, capacity), OrderedDict()
        for trial in range(120):
            before = OrderedDict(model)
            saved = cache.inspect()
            cache.begin(cache.sequence)
            for _ in range(10):
                entry = rng.choice(entries)
                key = entry.digest
                if rng.randrange(3) == 0:
                    value = cache.get(key)
                    assert value == model.get(key)
                    if key in model:
                        model.move_to_end(key)
                else:
                    cache.put(entry)
                    if key in model:
                        model.move_to_end(key)
                    elif entry.words <= capacity:
                        while sum(e.words for e in model.values())+entry.words > capacity:
                            model.popitem(last=False)
                        model[key] = entry
                same_state(cache, model)
                counts['reference_cache_operations'] += 1
            if trial % 3:
                cache.commit()
            else:
                cache.rollback()
                model = before
                assert cache.inspect() == saved
                counts['reference_rollbacks'] += 1
            same_state(cache, model)
        assert cache.work['words_peak'] <= capacity


def conversation(snapshot, slot, mirror, client, counts, unique=None):
    packet, predicted = mirror.prepare(snapshot, slot)
    work = Counter()
    answer = verify_cached(snapshot.pin, slot, packet, client, work)
    mirror.ack(packet.sequence)
    assert answer == predicted
    assert client.inspect() == mirror.cache.inspect()
    assert answer == verify_batch(snapshot.pin, (slot,), prove_batch(snapshot, (slot,)))[0]
    counts['accepted_queries'] += 1
    counts['body_bytes'] += packet_body_bytes(packet)
    counts['reuse_tokens'] += work['reuse_tokens']
    counts['misses'] += work['misses']
    counts['hash_input_bytes'] += work['hash_input_bytes']
    if unique is not None:
        for token in packet.tokens:
            if token is not None:
                digest = client.p.digest(token.header)
                assert digest not in unique
                unique.add(digest)
                counts['unique_version_loads'] += 1
    return answer, packet, work


def histories(profile):
    rng, tree = Random(810+profile.digit_bits), Tree(profile)
    latest, roots = {}, [(tree.snapshot(), {})]
    for row in range(280):
        slot = tree.slots if row < 64 or row % 19 == 0 else rng.randrange(tree.slots)
        tree.append(slot)
        latest[slot] = row
        if row % 7 == 0 or row > 260:
            roots.append((tree.snapshot(), dict(latest)))
    tree.accounting()
    tree.detach()
    return roots


def old_roots(counts):
    for profile in (Profile(), Profile(bits=24, digit_bits=3, pack=2, threshold=16),
                    Profile(bits=24, digit_bits=4, pack=1, threshold=16)):
        roots = histories(profile)
        schedule = list(range(len(roots)))+list(reversed(range(len(roots))))
        rng = Random(81)
        schedule += [rng.randrange(len(roots)) for _ in range(160)]
        for capacity in (0, 24, 150, 600, 1_000_000):
            mirror, client = Mirror(profile, capacity), Cache(profile, capacity)
            unique = set() if capacity == 1_000_000 else None
            previous_root = None
            for j, at in enumerate(schedule):
                snapshot, expected = roots[at]
                slot = (j*17+3) % snapshot.pin.capacity
                answer, packet, work = conversation(snapshot, slot, mirror, client, counts, unique)
                assert answer == expected.get(slot)
                if work['reuse_tokens'] and previous_root != snapshot.pin.root:
                    counts['cross_version_shared_queries'] += 1
                previous_root = snapshot.pin.root
                counts['independent_history_answers'] += 1
                counts['index_absence_answers'] += int(answer is None)
            assert client.work['words_peak'] <= capacity
            counts['cache_capacity_profiles'] += 1


def simple_tree():
    p, tree = Profile(), Tree(Profile())
    for slot in range(64):
        tree.append(slot)
    return p, tree


def rejection_checks(counts):
    p, tree = simple_tree()
    snapshot = tree.snapshot()
    base_mirror = Mirror(p, 100_000)
    full, _ = base_mirror.prepare(snapshot, 20)
    assert len(full.tokens) >= 3 and all(x is not None for x in full.tokens)
    last = full.tokens[-1]
    bad_header = bytes([last.header[0] ^ 1])+last.header[1:]
    mutations = [replace(full, tokens=full.tokens[:-1]),
                 replace(full, tokens=full.tokens+(None,)),
                 replace(full, tokens=(None,)+full.tokens[1:]),
                 replace(full, tokens=full.tokens[:-1]+(None,)),
                 replace(full, tokens=full.tokens[:-1]+(replace(last, header=bad_header),)),
                 replace(full, tokens=full.tokens[:-1]+(replace(last, chunks=last.chunks+(b'x',)),)),
                 replace(full, sequence=1), replace(full, sequence=True),
                 replace(full, tokens=list(full.tokens))]
    for capacity in (0, 100, 100_000):
        for bad in mutations:
            client = Cache(p, capacity)
            before = client.inspect()
            reject(lambda: verify_cached(snapshot.pin, 20, bad, client), counts, 'malformed_packets')
            assert client.inspect() == before and client.journal is None
        client = Cache(p, capacity)
        wrong = replace(snapshot.pin, rows=snapshot.pin.rows+1)
        reject(lambda: verify_cached(wrong, 20, full, client), counts, 'wrong_cut_counts')
        wrong = replace(snapshot.pin, profile=replace(p, digest_bytes=16))
        reject(lambda: verify_cached(wrong, 20, full, client), counts, 'wrong_profiles')
    base_mirror.abort(full.sequence)
    exhausted = Cache(p, 100)
    exhausted.sequence = 1 << p.bits
    reject(lambda: verify_cached(snapshot.pin, 20,
                                 replace(full, sequence=exhausted.sequence), exhausted),
           counts, 'sequence_word_overflow')
    assert exhausted.journal is None

    # Size the cache to keep the entire first path. A disjoint second path
    # shares the root and evicts earlier children. Reject AFTER those mutations.
    probe, warm_client = Mirror(p, 100_000), Cache(p, 100_000)
    conversation(snapshot, 20, probe, warm_client, counts)
    capacity = warm_client.used
    mirror, client = Mirror(p, capacity), Cache(p, capacity)
    _, first, _ = conversation(snapshot, 20, mirror, client, counts)
    before = client.inspect()
    prior_evicts = client.work['evictions']
    packet, _ = mirror.prepare(snapshot, 52)
    assert any(t is None for t in packet.tokens) and any(t is not None for t in packet.tokens)
    reject(lambda: verify_cached(snapshot.pin, 52, replace(packet, tokens=packet.tokens+(None,)), client),
           counts, 'late_failures_after_cache_changes')
    assert client.work['evictions'] > prior_evicts and client.inspect() == before
    mirror.abort(packet.sequence)
    assert mirror.cache.inspect() == before
    conversation(snapshot, 52, mirror, client, counts)

    # Full authenticated frames are accepted on hits. The mirror still predicts
    # the same deterministic LRU order; no whole-cache inventory is transmitted.
    mirror, client = Mirror(p, 100_000), Cache(p, 100_000)
    _, cold, _ = conversation(snapshot, 20, mirror, client, counts)
    packet, predicted = mirror.prepare(snapshot, 20)
    assert all(t is None for t in packet.tokens)
    forced = replace(packet, tokens=(cold.tokens[0],)+packet.tokens[1:])
    assert verify_cached(snapshot.pin, 20, forced, client) == predicted
    saved_pending = mirror.cache.inspect()
    reject(lambda: mirror.ack(packet.sequence+1), counts, 'wrong_acknowledgements')
    assert mirror.cache.inspect() == saved_pending
    reject(lambda: mirror.prepare(snapshot, 21), counts, 'concurrent_session_requests')
    mirror.ack(packet.sequence)
    assert client.inspect() == mirror.cache.inspect()
    counts['full_frames_on_hits'] += 1
    reject(lambda: verify_cached(snapshot.pin, 20, forced, client), counts, 'stale_sequences')
    reject(lambda: mirror.ack(packet.sequence), counts, 'duplicate_acknowledgements')

    # Root-count validation must run even when every requested node is cached.
    packet, _ = mirror.prepare(snapshot, 20)
    before = client.inspect()
    wrong = replace(snapshot.pin, rows=snapshot.pin.rows+1)
    reject(lambda: verify_cached(wrong, 20, packet, client), counts, 'wrong_cut_on_cache_hit')
    assert client.inspect() == before
    mirror.abort(packet.sequence)

    # Newer root at the identical coordinate cannot satisfy an old-root reuse.
    old = tree.snapshot()
    tree.append(20)
    new = tree.snapshot()
    mirror, client = Mirror(p, 100_000), Cache(p, 100_000)
    conversation(new, 20, mirror, client, counts)
    before = client.inspect()
    fake = Packet(client.sequence, (None,))
    reject(lambda: verify_cached(old.pin, 20, fake, client), counts, 'coordinate_alias_rejections')
    assert client.inspect() == before

    # A corrupt private child handle supplies a different frame. Its digest
    # is checked against the authentic directory, before either cache commits.
    directory = snapshot.root.directory
    children = list(directory.children)
    children[1] = children[2]
    head = replace(snapshot.root, directory=replace(directory, children=tuple(children)))
    bad = replace(snapshot, root=head)
    mirror = Mirror(p, 100_000)
    before = mirror.cache.inspect()
    reject(lambda: mirror.prepare(bad, 20), counts, 'private_hint_rejections')
    assert mirror.cache.inspect() == before and mirror.pending is None


def large_cache_union(counts):
    p, tree = simple_tree()
    snapshot = tree.snapshot()
    mirror, client, unique = Mirror(p, 100_000), Cache(p, 100_000), set()
    slots = tuple(range(1, 64, 2))
    for slot in slots:
        conversation(snapshot, slot, mirror, client, counts, unique)
    batch = prove_batch(snapshot, slots)
    assert len(unique) == len(batch)
    counts['online_batch_union_equalities'] += 1
    for slot in reversed(slots):
        _, packet, work = conversation(snapshot, slot, mirror, client, counts, unique)
        assert packet_body_bytes(packet) == 0 and work['hash_calls'] == 0
        counts['zero_body_warm_queries'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    lru_reference(counts)
    old_roots(counts)
    rejection_checks(counts)
    large_cache_union(counts)
    result = dict(status='passed', counts=dict(counts), timing_run=False,
                  logical_memory_only=True, full_raw_checkpoint_adapter=False,
                  general_lower_bound=False)
    data = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(data)
    print(data, end='')


if __name__ == '__main__':
    main()
