"""Check exact coalescence, packed collisions, detached rank openings and old original ranges."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
import nested_buffer as buf
import nested_postings as history


def check():
    rng = Random(18473)
    admissions = collisions = windows = 0
    for a in (1, 0xd14c0dd36fc070d9):
        layout = buf.Layout(64, 8, 7, a)
        keys = (1, 2, 4, 16, 1 << 58)
        heaps, expected = {k: [] for k in keys}, {k: [] for k in keys}
        previous = {k: [] for k in keys}
        for block in range(32):
            store = buf.Archive(layout)
            verified = buf.EMPTY
            for lane in range(8):
                key = rng.choice(keys)
                pos = 8*block+lane
                value = sha256(pos.to_bytes(8, "big")).digest()
                node = history.Node.single(pos, value)
                expected[key].append((pos, value))
                old = verified
                evidence = store.add(key, node)
                admissions += 1
                verified = buf.append(layout, old, key, node.ref, evidence)
                assert verified == store.state
                if evidence.candidates is not None:
                    collisions += any(v.key != key for v in evidence.candidates.rows)
                    rejected(buf.append, layout, old, key, node.ref, replace(evidence, candidates=None))
                for q in (*keys, 21):
                    _, entry = buf.find(layout, verified, q, store.lookup(q))
                    group = store.groups.get(q)
                    assert (entry.ref if entry else None) == (group.root().ref if group else None)
            payloads, proof = store.discharge()
            assert tuple(e.ref for e in buf.flush(layout, verified, proof)) == tuple(n.ref for _, n in payloads)
            for key, node in payloads:
                heaps[key].append(node)
            if block % 4 == 3:
                for key, parts in heaps.items():
                    if parts:
                        group = history.Group()
                        for node in parts:
                            group.append(node)
                        previous[key].append(group.root())
                        parts.clear()
            for key in keys:
                roots = previous[key]+heaps[key]
                refs = tuple(n.ref for n in roots)
                for _ in range(24):
                    hi = rng.randrange(pos+2)
                    lo = rng.randrange(hi+1)
                    for latest in (False, True):
                        proof = history.prove(roots, lo, hi, latest)
                        truth = tuple((p, v) for p, v in expected[key] if lo <= p < hi)
                        assert history.read(refs, lo, hi, latest, proof) == (truth[-1:] if latest else truth)
                        if proof:
                            rejected(history.read, refs, lo, hi, latest, proof[:-1])
                        windows += 1
    assert collisions and windows
    return dict(admissions=admissions, nonmatching_disclosed_candidates=collisions, historical_reads=windows)


if __name__ == "__main__":
    print(check())
