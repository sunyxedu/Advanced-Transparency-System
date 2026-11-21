"""Check old openings on both sides of cache deadlines and independently rebuild sealed rank headers."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from check_static_rsa_vector import read
import external_prefix_caps as caps
import paced_row_forest as forest


def reject(operation):
    try:
        operation()
    except ValueError:
        return
    raise AssertionError("unexpected accepted row proof")


def canonical_head(p, archive, rank, end, count):
    clock, backend = p.clocks[rank-1], p.backend
    base = end-count
    roots = [bytes(32)] * clock.header_size
    start = 0
    while start < count:
        width = 1
        while 2*width <= clock.b and start % (2*width) == 0 and start + 3*width <= count:
            width *= 2
        span = forest.Span(start, width.bit_length()-1)
        messages = [bytes(32)] * clock.b
        for i in range(start, start+width):
            messages[i] = archive.children[rank-1][base+i]
        c = backend.unit(backend.commit(messages))
        roots[span.slot] = p.record(rank, base, span, c)
        start += width
    return p.head(rank, base, count, backend.unit(backend.commit(roots)))


def counts(m, b, n):
    arrivals = n//m
    groups, partial = divmod(arrivals, b)
    flips = groups * (b - b.bit_length())
    for j in range(1, b.bit_length()):
        q = 1 << j
        flips += max(0, (partial-q//2)//q)
    return arrivals, arrivals+3*flips


def check(backend, arities, n):
    p = forest.Profile(backend, sha256(b"paced log stop/resume").digest(), n, arities=arities)
    archive = forest.Archive(p)
    leaves, saved, receipts = [], {}, []
    detached = archive.cuts[0]
    totals, maximum = Counter(), Counter()
    static_checks = unfinished = 0
    for t in range(1, n+1):
        row = sha256(b"original row" + t.to_bytes(4, "big")).digest()
        leaves.append(row)
        pin, packet = archive.append(row)
        receipts.append(packet)
        assert forest.advance(p, detached, row, packet) == pin
        detached = pin
        totals.update(archive.work)
        for k,v in archive.work.items():
            maximum[k] = max(maximum[k], v)
        for i in {0, (t-1)//3, (t-1)//2, t-1}:
            actual = archive.opening(t, i)
            assert forest.read(p, pin, i, actual) == leaves[i]
            saved[t, i] = actual
            for r, base, size, _, span in forest.path(p, t, i):
                header = archive.history[r-1][base+size]
                if span.slot >= header.cursor:
                    unfinished += 1
        if t < 4 or t in (7, 11, 15, 16, 19, 23, 31, 35, 63, 64, n):
            names = []
            for rank, digit in enumerate(p.digits(t), 1):
                end = t // p.clocks[rank-1].m
                names.append(canonical_head(p, archive, rank, end, digit) if digit else p.empty(rank))
                static_checks += 1
            assert p.pin(t, p.fold(names, p.end)) == pin
    for (cut, i), original in saved.items():
        assert archive.opening(cut, i) == original
    expected = [counts(c.m, c.b, n) for c in p.clocks]
    assert (totals["writes"], totals["changed_slots"]) == (sum(v[0] for v in expected), sum(v[1] for v in expected))
    assert maximum["writes"] <= len(p.digits(n)) and maximum["changed_slots"] <= 4*len(p.digits(n))
    broken = caps.decode(saved[n, 0])
    broken[2][-1][4] = bytes(32)
    reject(lambda: forest.read(p, detached, 0, caps.encode(broken)))
    other = forest.advance(p, archive.cuts[-2], bytes(32), receipts[-1])
    assert other != detached
    broken = caps.decode(receipts[-1])
    broken[0][0][2].append(p.one)
    reject(lambda: forest.advance(p, archive.cuts[-2], leaves[-1], caps.encode(broken)))
    reject(lambda: forest.read(p, archive.cuts[-2], 0, saved[n,0]))
    header_words = sum(len(v)*c.header_size for c,v in zip(p.clocks, archive.history, strict=True))
    heap_pairs = sum(2*job.width-1 for level in archive.jobs for job in level.values())
    return dict(arities=p.arities, records=n, historical_openings=len(saved), unfinished_header_reads=unfinished,
                checked_repacked_headers=static_checks, changed_attachment_checks=4, worst=maximum, total=totals,
                reserved_header_cells=header_words, reserved_run_heap_pairs=heap_pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("parameters", type=Path)
    public = read(parser.parse_args().parameters)
    print(json.dumps(dict(setup=public.identity.hex(), standard=check(public,None,67),
                          delayed=check(public,(16,4,4),70)), indent=2))
