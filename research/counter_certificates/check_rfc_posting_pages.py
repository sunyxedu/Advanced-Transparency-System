"""Short/long cutover, two-page boundary fences, and irregular posting suffixes."""

import json
from collections import Counter
from dataclasses import replace

from check_rfc_catalog_argument import frame
from rfc_catalog_query import Query
from rfc_posting_pages import PrivateQuery, dimensions, replay_query, witness
from rfc_posting_state import PostingIndex, Read


def rejects(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('accepted changed query data')


def check():
    archive = PostingIndex()
    inputs, original, stats = [], [archive.state.raw], Counter()
    for i in range(145):
        labels = [1] + ([2] if i % 3 else []) + ([3] if i % 5 == 0 else [])
        raw = frame(labels, bytes([i]))
        archive.append(raw)
        original.append(archive.state.raw)
        inputs.append((raw, labels))
        if i not in (0, 1, 2, 8, 15, 31, 64, 78, 144):
            continue
        n = i+1
        h, width = dimensions(n)
        for lo in range(n+1):
            for hi in sorted({lo, min(n, lo+1), min(n, lo+h-1), min(n, lo+h), n}):
                for key in (1, 2, 3, 4):
                    for latest in (False, True):
                        q = Query(key, lo, hi, latest)
                        pin = hi if (lo+key) % 2 else n
                        proof = witness(archive, pin, q)
                        actual = replay_query(archive.state, pin, original[pin], q, proof)
                        expected = tuple((j, inputs[j][0]) for j in range(lo, hi) if key in inputs[j][1])
                        if latest:
                            expected = expected[-1:]
                        assert actual == expected
                        assert isinstance(proof, Read) == (len(expected) >= h)
                        if isinstance(proof, Read):
                            stats['direct_long'] += 1
                        else:
                            stats['small'] += 1
                            if proof.pages:
                                pages = proof.pages
                                assert all(len(p) <= width for p in pages.rows)
                                stats['two_pages'] += len(pages.rows) == 2
                                stats['short_final_page'] += len(pages.rows[-1]) < width
    q = Query(1, 30, 35)
    proof = witness(archive, 44, q)
    assert type(proof) is PrivateQuery and len(proof.pages.rows) == 2
    replay = lambda altered: replay_query(archive.state, 44, original[44], q, altered)
    p = proof.pages
    for broken in (replace(p, rows=p.rows[:1]), replace(p, rows=p.rows[1:], first=p.first+1),
                   replace(p, siblings=p.siblings[:-1]), replace(p, siblings=p.siblings+(bytes(32),)),
                   replace(p, rows=(p.rows[0][1:], p.rows[1]))):
        rejects(lambda: replay(replace(proof, pages=broken)))
    rejects(lambda: replay(replace(proof, records=proof.records[:-1])))
    rejects(lambda: replay_query(archive.state, 44, bytes(32), q, proof))
    rejects(lambda: replay_query(archive.state, 44, original[44], q, archive.read(44, q)))
    return dict(stats)


if __name__ == '__main__':
    print(json.dumps(check()))
