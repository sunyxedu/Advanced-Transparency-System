"""Verify chronological reads through partial freezes and check per-arrival fanout and storage bounds."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
import nested_paced as paced
import nested_postings as hist
import nested_routing as eager
import nested_terminal as terminal


def check(seed):
    rng = Random(seed)
    p = paced.Profile(128, 2, 8, 10)
    model = paced.Archive(p, rng)
    plain = eager.Archive(eager.Profile(128, 2, 8, 10), Random(seed))
    truth, stats = {}, Counter()
    pool = [*(k << 120 for k in range(64)), 1, 2, 3, 4]
    for i in range(1300):
        key = (pool[(i*13)%64] if i < 800 else (rng.choice(pool) if i % 5 == 0 else pool[i%4]))
        val = sha256(i.to_bytes(8, "big")).digest()
        leaf = hist.Node.single(i, val)
        truth.setdefault(key, []).append((i, val))
        old = model.root
        op = model.add(key, leaf)
        assert p.seal(paced.verify(p, 0, 0, old, key, leaf.ref, op)) == model.root
        walk, length = op, 0
        while walk is not None:
            stats["closures"] += walk.closed is not None
            if type(walk.admission) is terminal.Update:
                stats["terminal"] += 1
            else:
                stats["duplicates"] += bool(walk.admission.admission.peaks)
            length += 1
            if walk.sent:
                stats["vector_cuts"] += walk.sent.cut is not None
                stats["within_child"] += walk.sent.cut is None
            walk = walk.sent.child if walk.sent else None
        stats["max_paced"] = max(stats["max_paced"], length)
        assert length <= p.depth+1
        unpaced = [plain.add([(key, leaf)])]
        calls = 0
        while unpaced:
            call = unpaced.pop()
            calls += 1
            if call.full:
                unpaced.extend(call.full.children)
        stats["max_eager"] = max(stats["max_eager"], calls)
        if op.sent is not None and i % 17 == 0:
            rejected(paced.verify, p, 0, 0, old, key, leaf.ref, replace(op, sent=None))
        active = frozen = pending = logical = 0
        for site in model.pages.values():
            n = site.local.state.header.count
            active += n
            logical += site.local.state.header.lanes
            if site.waiting:
                state = site.waiting.state
                k = state.dense.header.count
                frozen += k
                pending += k-state.sent
                assert state.sent <= n
        assert frozen <= pending+active and active+pending <= i+1
        assert logical+pending+stats["terminal"]+stats["duplicates"] == i+1
        stats["max_frozen_rows"] = max(stats["max_frozen_rows"], frozen)
        for q in (key, pool[0], rng.choice(pool), 54321):
            lo, hi = sorted((rng.randrange(i+2), rng.randrange(i+2)))
            for lo, hi in ((lo, hi), (0, i+1)):
                expected = tuple(v for v in truth.get(q, ()) if lo <= v[0] < hi)
                for latest in (False, True):
                    proof = model.open(q, lo, hi, latest)
                    result = paced.read(p, model.root, q, lo, hi, latest, proof)
                    assert result == (expected[-1:] if latest else expected)
                    stats["reads"] += 1
                    for pos, row in enumerate(proof.path):
                        desc = row.desc
                        if type(desc) is paced.Page and desc.current is not None and p.prefix(q, desc.level) == desc.start:
                            if p.slot(q, desc.level) == desc.current.slot:
                                stats["overlay_reads"] += 1
                                if stats["overlay_reads"] % 71 == 1:
                                    corrupt = replace(row, edge=desc.current.root)
                                    rejected(paced.read, p, model.root, q, lo, hi, latest,
                                             replace(proof, path=(*proof.path[:pos], corrupt, *proof.path[pos+1:])))
    assert stats["overlay_reads"] and stats["within_child"] and stats["vector_cuts"] <= 2*p.arity*stats["closures"]
    return dict(stats)


if __name__ == "__main__":
    print(check(6271))
