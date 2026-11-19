"""Check full-key aliasing, independent updates and historical openings across repeated-key subdirectories."""

from dataclasses import replace
from hashlib import sha256
from itertools import product
from random import Random

import balanced_history as balanced
from check_vindex_history import rejected
import nested_postings as hist
import repeat_directory as repeat


def atom(i):
    return hist.Node.single(i, sha256(i.to_bytes(8, "big")).digest())


def profile(width, size, bits, child):
    tag = max(13, 3 * (size - 1).bit_length() + 1)
    return repeat.Profile(width, bits, size, tag, 4, child)


def local_sequences():
    inner = balanced.Profile(256, 2, 4, 13, 4)
    p = profile(256, 8, 2, inner)
    keys = (0, 1, 1 << 255)
    checks = runs = 0
    for seq in product(keys, repeat=5):
        local = p.new_buffer(Random(271))
        state = p.empty_buffer
        for i, key in enumerate(seq):
            n = atom(i)
            step = local.advance([(key, n)])
            state = p.advance_buffer(state, [(key, n.ref)], step)
            assert state == local.state
        for key in (*keys, 2, (1 << 255) + 1):
            proof, roots = local.lookup(key)
            heads = p.lookup_buffer(state, key, proof)
            assert heads == tuple(node.ref for node in roots)
            for low, high in ((0, 5), (2, 4), (3, 3)):
                result = hist.read(heads, low, high, False, hist.prove(roots, low, high, False))
                assert tuple(i for i, _ in result) == tuple(i for i in range(low, high) if seq[i] == key)
                checks += 1
        tail = [(key, atom(j)) for j, key in enumerate(keys, start=len(seq))]
        closed, witness = local.discharge(tail)
        assert list(p.close_buffer(state, [(k,n.ref) for k,n in tail], witness)) == [(k,n.ref) for k,n in closed]
        rejected(p.close_buffer, state, [(k,n.ref) for k,n in tail], replace(witness, rows=witness.rows[1:]))
        runs += 1
    return runs, checks


def nested_orders():
    width = 2048
    bottom = balanced.Profile(width, 2, 4, 13, 4)
    middle = profile(width, 16, 2, bottom)
    p = profile(width, 64, 3, middle)
    local = p.new_buffer(Random(191))
    state = p.empty_buffer
    orders = []
    # Every sparse full key has the same outer and middle tag. Non-equal names must still open exactly.
    seq = list(range(20)) + list(range(20)) + list(range(8)) + list(range(3, 11))
    for i, key in enumerate(seq):
        n = atom(i)
        before = state
        step = local.advance([(key, n)])
        state = p.advance_buffer(before, [(key, n.ref)], step)
        assert state == local.state and (step[0].directory is None) == (i == 0)
        if i == 1:
            rejected(p.advance_buffer, before, [(key, n.ref)], (replace(step[0], directory=None),))
        orders.append(key)
    assert local.repeat.top.rank > 0 and local.repeat.top.local.repeat is not None
    assert local.repeat.top.local.repeat.top.rank > 0
    for key in range(21):
        proof, nodes = local.lookup(key)
        heads = p.lookup_buffer(state, key, proof)
        assert heads == tuple(n.ref for n in nodes)
        rejected(p.lookup_buffer, state, key, replace(proof, directory=None))
        rejected(p.lookup_buffer, state, key, replace(proof, key=key+100))
        for i in range(len(seq)+1):
            for latest in (False, True):
                found = hist.read(heads, 0, i, latest, hist.prove(nodes, 0, i, latest))
                truth = tuple(pos for pos, k in enumerate(orders[:i]) if k == key)
                assert tuple(pos for pos, _ in found) == (truth[-1:] if latest else truth)
    return state.size, local.repeat.top.rank, local.repeat.top.local.repeat.top.rank


def routed():
    width = 256
    p = profile(width, 16, 2, profile(width, 8, 2, balanced.Profile(width, 2, 4, 13, 4)))
    rng = Random(8103)
    arc = balanced.Archive(p, rng)
    keys = sorted({*range(17), *(rng.getrandbits(width) for _ in range(78))})
    queries, events = 0, {}
    for i in range(138):
        packet = rng.sample(keys, rng.choice((1, 1, 1, 3, 7, 25)))
        n = atom(i)
        old = arc.root
        transition = arc.add([(k, n) for k in packet])
        assert arc.root == balanced.verify(p, old, [(k, n.ref) for k in packet], transition)
        for k in packet:
            events.setdefault(k, []).append(i)
        for k in (keys[0], *rng.sample(keys, 4), 120):
            for low, high in ((0, i+1), (i//3, i), (i, i)):
                expected = tuple(x for x in events.get(k, ()) if low <= x < high)
                for latest in (False, True):
                    proof = arc.open(k, low, high, latest)
                    got = balanced.read(p, arc.root, k, low, high, latest, proof)
                    assert tuple(pos for pos,_ in got) == (expected[-1:] if latest else expected)
                    queries += 1
    assert arc.top.rank >= 2
    return queries, arc.top.rank


if __name__ == "__main__":
    print("tag alias sequences and windows", local_sequences(), flush=True)
    print("nested pending transitions and ranks", nested_orders(), flush=True)
    print("balanced historical queries and rank", routed(), flush=True)
