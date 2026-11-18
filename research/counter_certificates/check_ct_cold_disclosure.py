"""Verify RFC-shaped cold query disclosures against independent full raw scans."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json

import check_selective_raw as raw
from check_cold_ct_leaf_bound import tree_root
from ct_cold_disclosure import Archive, Disclosure, Latest, Window, read


def rejects(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("invalid disclosure accepted")


def check(pattern, counts):
    archive = Archive()
    for i, hit in enumerate(pattern):
        archive.append(raw.encode_record([b'z', b'z'] if hit else [b'x'], i.to_bytes(2, 'big')))
    for n in range(len(pattern)+1):
        blobs = archive.records[:n]
        root = tree_root([sha256(b'\x00'+r).digest() for r in blobs])
        assert archive.tree.at(n).root == root
        matches = tuple((i, r) for i, r in enumerate(blobs) if b'z' in raw.decode_labels(r))
        last = matches[-1] if matches else None
        p = last[0] if last else None
        latest = Latest(b'z', p)
        proof = archive.prove(n, [latest])
        assert len(proof.records) == n-(p or 0) and len(proof.siblings) == (p or 0).bit_count()
        assert read(n, root, [latest], Disclosure(iter(proof.records), iter(proof.siblings)),
                    raw.decode_labels) == (last,)
        counts['exact_suffix_openings'] += 1
        for a in range(n+1):
            for b in range(a, n+1):
                window = Window(b'z', a, b)
                proof = archive.prove(n, [window])
                assert tuple(proof.records) == tuple(blobs[a:b])
                result = tuple(r for r in matches if a <= r[0] < b)
                assert read(n, root, [window], proof, raw.decode_labels) == (result,)
                combined = archive.prove(n, [window, latest])
                union = set(range(a, b)) | set(range(p or 0, n))
                assert tuple(combined.records) == tuple(blobs[i] for i in sorted(union))
                assert read(n, root, [window, latest], combined, raw.decode_labels) == (result, last)
                counts['range_and_shared_suffix'] += 1
        if n:
            false = Latest(b'z', None if last else 0)
            rejects(lambda: read(n, root, [false], archive.prove(n, [false]), raw.decode_labels))
            proof = archive.prove(n, [latest])
            rejects(lambda: read(n, root, [latest], replace(proof, records=proof.records[1:]), raw.decode_labels))
            rejects(lambda: read(n, root, [latest], replace(proof, siblings=proof.siblings+(root,)), raw.decode_labels))
            rejects(lambda: read(n, bytes(32), [latest], proof, raw.decode_labels))
            counts['false_claim_or_modified_proof'] += 4
        if n >= 4:
            qs = (Window(b'z', 0, 1), Window(b'x', n-2, n), Window(b'x', n-1, n))
            disjoint = archive.prove(n, qs)
            assert len(disjoint.records) == 3
            expected = tuple(tuple((i, blobs[i]) for i in range(q.start, q.stop)
                                   if q.key in raw.decode_labels(blobs[i])) for q in qs)
            assert read(n, root, qs, disjoint, raw.decode_labels) == expected
            counts['disjoint_with_overlapping_keys'] += 1


if __name__ == '__main__':
    counts = Counter()
    for pattern in product((False, True), repeat=6):
        check(pattern, counts)
    print(json.dumps(dict(counts), sort_keys=True))
