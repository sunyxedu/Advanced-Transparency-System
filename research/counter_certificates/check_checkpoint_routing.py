"""Check transient closures and exact historical reads against their unbuffered raw input."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
import checkpoint_buffer as cb
import checkpoint_routing as directory
import nested_postings as hist


def item(k, at):
    return k, hist.Node.single(at, sha256(at.to_bytes(8, "big")).digest())


def local_cases(p):
    stats = Counter()
    g = p.layout.capacity
    for old_size in range(g):
        for take in range(1, g+1):
            live = cb.Archive(p, Random(991))
            old = [item(0 if i%4 else 1, i) for i in range(old_size)]
            if old:
                first = live.advance(old)
                assert cb.advance(p, cb.EMPTY, [(k,n.ref) for k,n in old], first) == live.state
            batch = [item(i%4, old_size+i) for i in range(take)]
            before = live.state
            n = min(g-old_size, take)
            if old_size+n == g:
                heads, proof = live.discharge(batch[:n])
                checked = cb.close(p, before, [(k,v.ref) for k,v in batch[:n]], proof)
                assert checked == tuple((k,n.ref) for k,n in heads)
                if proof.peaks:
                    rejected(cb.close, p, before, [(k,v.ref) for k,v in batch[:n]], replace(proof, peaks=()))
                    stats["multiple_old_peaks"] += 1
                if proof.opening is not None:
                    rejected(cb.close, p, before, [(k,v.ref) for k,v in batch[:n]], replace(proof, opening=None))
                expected = {}
                for k, node in old+batch[:n]:
                    expected.setdefault(k, []).append(node.ref.first)
                assert list(expected) == [k for k, _ in heads]
                for k, node in heads:
                    ans = hist.read((node.ref,), 0, 2*g, False, hist.prove([node], 0, 2*g, False))
                    assert [i for i, _ in ans] == expected[k]
                live = cb.Archive(p, Random(798))
                before, batch = cb.EMPTY, batch[n:]
                stats["closes"] += 1
            tail = live.advance(batch)
            assert cb.advance(p, before, [(k,n.ref) for k,n in batch], tail) == live.state
            stats["cases"] += 1
    return stats


def system(p, seed):
    source, coins = Random(seed), Random(seed+37)
    model, truth, stats = directory.Archive(p, coins), {}, Counter()
    keys = [0, 1, 2, 3, *(source.getrandbits(p.width) for _ in range(36))]
    pos = 0
    for e in range(190):
        rows = []
        for _ in range(source.randint(1, p.layout.capacity)):
            k = source.choice(keys[:4] if pos % 4 else keys)
            group = hist.Group()
            for _ in range(1+int(pos%5 == 0)):
                _, n = item(k, pos)
                truth.setdefault(k, []).append((pos, n.value))
                group.append(n)
                pos += 1
            rows.append((k, group.root()))
        old = model.root
        op = model.add(rows)
        refs = [(k,n.ref) for k,n in rows]
        assert p.seal(directory.verify(p, 0, 0, old, refs, op)) == model.root
        if e % 17 == 0:
            rejected(directory.verify, p, 0, 0, bytes(32), refs, op)
            if op.full:
                rejected(directory.verify, p, 0, 0, old, refs, replace(op, full=None))
        stack = [op]
        while stack:
            at = stack.pop()
            if at.full:
                stats["flushed_pages"] += 1
                stack.extend(at.full.children)
        for key in (0, 1, keys[-1], 0x9881):
            a,b = sorted((source.randrange(pos+1),source.randrange(pos+1)))
            for lo,hi in ((a,b),(0,pos),(a,a)):
                target = tuple(x for x in truth.get(key, ()) if lo <= x[0] < hi)
                for latest in (False, True):
                    proof = model.open(key,lo,hi,latest)
                    result = directory.read(p,model.root,key,lo,hi,latest,proof)
                    assert result == (target[-1:] if latest else target)
                    if e % 41 == 0 and proof.path:
                        rejected(directory.read,p,model.root,key,lo,hi,latest,replace(proof,path=proof.path[:-1]))
                    stats["cold_reads"] += 1
    assert model.tips and stats["flushed_pages"]
    return stats


if __name__ == "__main__":
    for capacity in (4, 8, 16):
        p = directory.Profile(256, 2, capacity, 3*(capacity-1).bit_length()+1)
        counts = local_cases(p)
        counts.update(system(p, 6457))
        if capacity > p.cutoff:
            assert counts["multiple_old_peaks"]
        print(capacity, dict(counts))
