"""Check radix work and raw-root folding, then exercise the nonbinary cold proof path."""

import argparse
import json
from dataclasses import replace
from functools import cache
from pathlib import Path
from unittest import TestCase

from check_rfc_catalog_argument import frame, oracle
from ct_cold_disclosure import TreeHash
from rank_page_cover import split_size
from rfc_catalog_archive import Archive, fold, layout, new_run_size, verify_answer
from rfc_catalog_argument import Catalog, MidenArgument
from rfc_catalog_query import Query, consistency_path, open_catalog


def structural(limit=2048):
    @cache
    def reference(start, size):
        if size == 1:
            return TreeHash.leaf(start.to_bytes(4, 'big'))
        left = split_size(size)
        return TreeHash.join(reference(start, left), reference(start+left, size-left))

    cuts, exact = 0, 0
    for bits in range(1, 9):
        parts, work = [], 0
        for size in range(1, limit+1):
            width = new_run_size(size, bits)
            while parts and parts[-1][0] >= size-width:
                parts.pop()
            parts.append((size-width, width))
            assert parts == layout(size, False, bits)
            binary = []
            for start, count in parts:
                local = layout(count, False)
                nodes = [reference(start+off, n) for off, n in local]
                assert fold(nodes) == reference(start, count)
                binary.extend((start+off, n) for off, n in local)
            assert binary == layout(size, False)
            assert fold([reference(off, n) for off, n in binary]) == reference(0, size)
            work += width
            if size > 1 and size.bit_count() == 1 and (size.bit_length()-1) % bits == 0:
                levels = (size.bit_length()-1)//bits
                assert work == size + levels * size * ((1 << bits)-1)//2
                exact += 1
            cuts += 1
    # A fixed absent key forces a rank-zero opening on every independent interval.
    for size in range(1, 101):
        catalog = Catalog([frame([1], i.to_bytes(2, 'big')) for i in range(size)])
        opened = open_catalog(catalog, Query(0, 0, size))
        assert opened.rank == 0 and opened.after == catalog.rows[0]
        assert len(opened.siblings) == (size-1).bit_length()
    return {'radix_cuts': cuts, 'exact_work_checks': exact, 'leftmost_path_checks': 100}


def end_to_end(vm):
    errors = TestCase()
    archive = Archive(vm, radix_bits=2)
    records = tuple(frame([7], bytes([i])) if i in (2, 6, 12) else bytes([255, i])
                    for i in range(13))
    for i, raw in enumerate(records, 1):
        archive.append(raw)
        assert archive.pin(i) == oracle(records[:i])[:32]
    root = archive.pin(13)
    q = Query(7, 0, 13)
    answer = archive.answer(13, q)
    first, second = answer.parts
    assert [first.evidence.statement.size, second.evidence.statement.size] == [12, 1]
    assert len(first.binary_peaks) == 2 and not second.binary_peaks
    assert TreeHash.join(first.raw_root, second.raw_root) != root
    assert verify_answer(vm, 13, root, q, answer) == tuple((i, records[i]) for i in (2, 6, 12))
    bad_parts = [replace(first, binary_peaks=()), replace(first, binary_peaks=first.binary_peaks[::-1]),
                 replace(first, binary_peaks=(bytes(32),first.binary_peaks[1])),
                 replace(first, raw_root=bytes(32))]
    for bad in bad_parts:
        with errors.assertRaises(ValueError):
            verify_answer(vm, 13, root, q, replace(answer, parts=(bad, second)))
    # Verify exactly these later raw runs at an earlier externally pinned 12-leaf root.
    prefix_query = Query(7, 0, 12, True)
    past = archive.answer(13, prefix_query)
    assert past.parts[1].evidence is None
    path = consistency_path(archive.raw.at(13), 12)
    assert verify_answer(vm, 12, archive.pin(12), prefix_query,
                         replace(past, consistency=path)) == ((6, records[6]),)
    missing = Query(404, 0, 13)
    assert verify_answer(vm, 13, root, missing, archive.answer(13, missing)) == ()
    return {'fresh_run_sizes': [12, 1], 'fresh_raw_peak_sizes': [8, 4, 1],
            'original_root': root.hex(), 'bad_run_frontiers_rejected': len(bad_parts)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('miden', type=Path, help='trusted miden-vm 0.36.4 executable')
    args = parser.parse_args()
    print(json.dumps({**structural(), **end_to_end(MidenArgument(args.miden))}, sort_keys=True))
