"""Fresh and historical keyed reads with real full Miden arguments and independent CT pins."""

import argparse
import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest import TestCase, mock

from check_rfc_catalog_argument import frame, oracle
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_archive import Answer, Archive, KeyEvidence, Part, verify_answer
from rfc_catalog_argument import Catalog, MidenArgument, projected_keys
from rfc_catalog_query import Query, consistency_path, open_catalog


def check(vm):
    vm.check_program()
    errors = TestCase()
    records = (frame([7, 7], b'a'), frame([2, 7]), b'\xff', frame([3], b'x'*6),
               b'', frame([7, 0]), b'\xffq')
    masses = [0]
    pins = [TreeHash.empty]
    archive = Archive(vm)
    queries, frontier_reads, anchors, latest_shortcuts = 0, 0, 0, 0

    def ask(size, q):
        nonlocal queries, frontier_reads, anchors, latest_shortcuts
        answer = archive.answer(size, q)
        result = verify_answer(vm, size, pins[size], q, answer)
        want = [(i, records[i]) for i in range(q.start, q.stop) if q.key in projected_keys(records[i])]
        assert result == tuple(want[-1:] if q.latest else want)
        assert not size or masses[answer.end] < 2 * masses[size]
        queries += 1
        anchors += answer.single_catalog
        frontier_reads += not answer.single_catalog and len(answer.parts) > 1
        latest_shortcuts += bool(q.latest and result and answer.parts and answer.parts[0].evidence is None)
        return answer

    for i, raw in enumerate(records, 1):
        archive.append(raw)
        masses.append(masses[-1] + 1 + len(raw) + len(projected_keys(raw)))
        pins.append(oracle(records[:i])[:32])
        assert archive.pin(i) == pins[i]
        ask(i, Query(404, 0, i))
        ask(i, Query(7, 0, i, True))

    assert [end for end, _ in archive.sealed] == [1, 3]
    assert [r.catalog.statement.size for r in archive.peaks] == [4, 2, 1]
    assert sum(masses[end] for end, _ in archive.sealed) < 4 * masses[-1]
    for t in range(len(records)+1):
        for key in (0, 2, 7, 404):
            for latest in (False, True):
                ask(t, Query(key, 0, t, latest))
        ask(t, Query(7, t//2, t))
    assert anchors and frontier_reads and latest_shortcuts

    # A private new suffix with a matching key cannot influence the old answer.
    size = 2
    q = Query(7, 0, size, True)
    divergent = records[:size] + (frame([7, 7], b'an unrelated extension'),)
    catalog = Catalog(divergent)
    evidence = KeyEvidence(catalog.statement, vm.prove(catalog), open_catalog(catalog, q))
    tree = Directory(TreeHash, True)
    for record in divergent:
        tree.append_leaf(TreeHash.leaf(record))
    alt = Answer(len(divergent), True, (Part(catalog.statement.raw_root, evidence),),
                 consistency_path(tree.at(len(divergent)), size))
    assert archive.answer(size, q).parts[0].raw_root != alt.parts[0].raw_root
    assert verify_answer(vm, size, pins[size], q, alt) == ((1, records[1]),)

    def reject(n, root, q, a):
        with errors.assertRaises(ValueError):
            verify_answer(vm, n, root, q, a)

    reject(size, bytes(32), q, alt)
    reject(size, pins[size], q, replace(alt, consistency=()))
    reject(size, pins[size], Query(7, 0, size+1), alt)
    reject(size, pins[size], q, replace(alt, parts=(Part(catalog.statement.raw_root, None),)))
    latest = replace(evidence, opening=replace(evidence.opening, records=(divergent[-1],)))
    reject(size, pins[size], q, replace(alt, parts=(Part(catalog.statement.raw_root, latest),)))
    fresh = Query(404, 0, len(records))
    a = archive.answer(len(records), fresh)
    reject(len(records), pins[-1], fresh, replace(a, parts=a.parts[1:]))
    reject(len(records), pins[-1], fresh, replace(a, parts=tuple(reversed(a.parts))))
    reject(len(records), pins[-1], fresh, replace(a, single_catalog=True))
    reject(len(records), pins[-1], fresh, replace(a, parts=(replace(a.parts[0], evidence=None),
                                                           *a.parts[1:])))
    exposed = a.parts[1].evidence
    inconsistent = replace(exposed, statement=replace(exposed.statement, rows=1))
    reject(len(records), pins[-1], fresh, replace(a, parts=(a.parts[0],
           replace(a.parts[1], evidence=inconsistent), a.parts[2])))

    saved = (tuple(archive.sealed), tuple(archive.peaks), archive.mass, archive.pin(len(records)))
    with mock.patch.object(vm, 'prove', side_effect=ValueError('prover failed')):
        with errors.assertRaises(ValueError):
            archive.append(frame([1], b'x'*50))
    assert saved == (tuple(archive.sealed), tuple(archive.peaks), archive.mass, archive.pin(len(records)))
    assert len(archive.records) == archive.raw.count == len(records)
    retained = [r for _,r in archive.sealed] + archive.peaks
    return {'records': len(records), 'pinned_read_checks': queries, 'single_anchor_reads': anchors,
            'multi_peak_reads': frontier_reads, 'latest_early_stops': latest_shortcuts,
            'different_valid_extensions': 2, 'bad_answers_rejected': 10,
            'sealed_ends': [end for end, _ in archive.sealed],
            'retained_proof_bytes': [len(r.proof) for r in retained],
            'retained_proof_sha256': [sha256(r.proof).hexdigest() for r in retained]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('miden', type=Path, help='trusted miden-vm 0.36.4 executable')
    print(json.dumps(check(MidenArgument(parser.parse_args().miden)), sort_keys=True))
