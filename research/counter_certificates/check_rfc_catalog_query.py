"""Check canonical RFC paths, catalog boundaries, latest values, and full history."""

import argparse
import base64
import json
from dataclasses import replace
from itertools import product
from pathlib import Path
from unittest import TestCase

from check_rfc_catalog_argument import frame
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_argument import Catalog
from rfc_catalog_query import Query, consistency_path, open_catalog, verify_consistency, verify_opening


def check(vectors=None):
    errors = TestCase()
    directory = Directory(TreeHash, True)
    roots = [TreeHash.empty]
    for i in range(65):
        directory.append_leaf(TreeHash.leaf(bytes([i])))
        roots.append(directory.root())
    pairs = 0
    for n, root in enumerate(roots):
        cut = directory.at(n)
        for m in range(n+1):
            path = consistency_path(cut, m)
            verify_consistency(m, n, roots[m], root, path)
            with errors.assertRaises(ValueError):
                verify_consistency(m, n, roots[m], root, path+(bytes(32),))
            if path:
                with errors.assertRaises(ValueError):
                    verify_consistency(m, n, roots[m], root, path[:-1])
                with errors.assertRaises(ValueError):
                    verify_consistency(m, n, bytes(32), root, path)
            pairs += 1
    crosschecks = 0
    if vectors:
        pairs_in_order = ((m, n) for n in range(1, 66) for m in range(1, n+1))
        with vectors.open() as reader:
            for line in reader:
                m, n, old, new, path = json.loads(line)
                assert (m, n) == next(pairs_in_order)
                expected = tuple(base64.b64decode(h) for h in path or ())
                assert consistency_path(directory.at(n), m) == expected
                assert (roots[m], roots[n]) == (base64.b64decode(old), base64.b64decode(new))
                crosschecks += 1
        assert crosschecks == 65*66//2

    records = tuple(frame([i % 5, i % 3, 7, 7], bytes([i])) for i in range(49))
    catalog = Catalog(records)
    cases = 0
    for key, latest in product(range(11), (False, True)):
        for lo in range(0, 50, 7):
            for hi in range(lo, 50, 3):
                q = Query(key, lo, hi, latest)
                result = verify_opening(catalog.statement, q, open_catalog(catalog, q))
                indices = [i for i in range(lo, hi) if key in (i % 5, i % 3, 7)]
                assert result == tuple((i, records[i]) for i in (indices[-1:] if latest else indices))
                cases += 1
    q = Query(7, 5, 20)
    valid = open_catalog(catalog, q)
    for bad in (replace(valid, before=None), replace(valid, hits=valid.hits[1:]),
                replace(valid, hits=valid.hits[1:]+valid.hits[:1]), replace(valid, after=None),
                replace(valid, rank=valid.rank-1), replace(valid, siblings=valid.siblings[:-1]),
                replace(valid, siblings=valid.siblings+(bytes(32),)), replace(valid, records=()),
                replace(valid, records=(b'different',)+valid.records[1:])):
        with errors.assertRaises(ValueError):
            verify_opening(catalog.statement, q, bad)
    for records in ((), (b'\xff',)):
        empty = Catalog(records)
        for latest in (False, True):
            q = Query(0, 0, len(records), latest)
            assert verify_opening(empty.statement, q, open_catalog(empty, q)) == ()
    return {'prefix_pairs': pairs, 'reference_paths': crosschecks, 'range_queries': cases}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--vectors', type=Path, help='JSONL from transparency-dev/merkle v0.0.2')
    print(json.dumps(check(parser.parse_args().vectors), sort_keys=True))
