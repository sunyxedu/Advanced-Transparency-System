"""Check raw historical results against a scan and account for true-key merges at all spatial depths."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
import nested_perfect_buffer as perfect
import nested_postings as hist
import nested_routing as route
import nested_terminal as terminal


def count(call, stats):
    stats["calls"] += 1
    stats["max_batch"] = max(stats["max_batch"], len(call.steps))
    for op in call.steps:
        if type(op) is terminal.Update:
            stats["terminal"] += 1
        else:
            assert type(op) is perfect.Update
            stats["admissions"] += 1
            stats["duplicates"] += bool(op.admission.peaks)
            stats["rekeys"] += op.change is not None
    if call.full is not None:
        stats["flushes"] += 1
        for child in call.full.children:
            count(child, stats)


def run(seed, repeated):
    rng = Random(seed)
    p = route.Profile(64, 2, 8, 7)
    index = route.Archive(p, rng)
    pool = [0, 1, 2, 3, *(rng.getrandbits(64) for _ in range(30))]
    truth, stats = {}, Counter()
    last = route.NIL
    records = 0
    for block in range(140):
        length = rng.randint(1, 8)
        rows = []
        for i in range(length):
            pos = records+i
            key = (0 if pos % 4 else rng.choice(pool)) if repeated else pool[(pos*13)%len(pool)]
            value = sha256(pos.to_bytes(8, "big")).digest()
            truth.setdefault(key, []).append((pos, value))
            rows.append((key, hist.Node.single(pos, value)))
        records += length
        proof = index.add(rows)
        source = [(k, v.ref) for k, v in rows]
        derived = route.verify_call(p, 0, 0, last, source, proof)
        assert p.seal(derived) == index.root
        count(proof, stats)
        if block % 20 == 0:
            rejected(route.verify_call, p, 0, 0, bytes(32), source, proof)
            rejected(route.verify_call, p, 0, 0, last, source, replace(proof, steps=proof.steps[:-1]))
        last = index.root
        for key in [0, 5, rng.choice(pool), rng.choice(pool)]:
            for lo, hi in [(0, records), (records//2, records//2), tuple(sorted(rng.sample(range(records+1), 2)))]:
                want = tuple(pair for pair in truth.get(key, ()) if lo <= pair[0] < hi)
                for latest in (False, True):
                    proof = index.open(key, lo, hi, latest)
                    got = route.read(p, last, key, lo, hi, latest, proof)
                    assert got == (want[-1:] if latest else want)
                    if proof.path and block % 17 == 0:
                        rejected(route.read, p, last, key, lo, hi, latest, replace(proof, path=proof.path[:-1]))
                    if proof.history and block % 17 == 0:
                        rejected(route.read, p, last, key, lo, hi, latest, replace(proof, history=proof.history[:-1]))
                    stats["original_windows"] += 1
    roots = stats["terminal"] + sum(l.local.state.header.lanes for l in index.pages.values())
    assert records == roots + stats["duplicates"]
    assert stats["admissions"]+stats["terminal"] <= records*(p.depth+1)
    assert stats["flushes"]*p.layout.capacity <= stats["admissions"]
    assert all(v.local.state.header.count or len(v.edges) >= 2 for v in index.pages.values())
    assert stats["rekeys"] and stats["duplicates"]
    return dict(rows=records, live_history_roots=roots, pages=len(index.pages), **stats)


if __name__ == "__main__":
    for seed, repeated in ((72, False), (6548, True)):
        print(run(seed, repeated))
