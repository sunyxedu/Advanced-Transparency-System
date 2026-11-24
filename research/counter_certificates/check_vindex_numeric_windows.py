"""Exercise ordered absence and native backward pages at two unmodified VIndex checkpoints."""

import argparse
from base64 import b64decode, b64encode
from bisect import bisect_left
from collections import defaultdict
from itertools import product
import json
import os
from pathlib import Path
from random import Random
from shutil import copyfile, which
from subprocess import run
from tempfile import TemporaryDirectory

from check_named_prefix_patricia import inputs
from check_shared_window_genesis import config
from check_vindex_external_audit import AREA as ORIGINAL, REV
from ct_cold_disclosure import visit
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
from vindex_external_audit import ExternalAudit
from vindex_history import Page, fold, verify_raw_records
from vindex_numeric_windows import Window, elementary, numeric_endpoint, page_plan, two_frontiers, union_bytes


AREA = Path('tmp/vindex-numeric-windows-2026-11-24')
SRC = Path(__file__).resolve().with_name('vindex_numeric_windows.go.in')
CASES = {'go': (24576, 49152), 'sabre': (4096, 8192)}


def build(work=None):
    public = (ORIGINAL / 'incubator').resolve()
    require(run(['git', '-C', public, 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip() == REV,
            'unrecognized upstream VIndex checkout')
    run(['git', '-C', public, 'diff', '--quiet', 'HEAD', '--', 'go.mod', 'go.sum', 'vindex/client', 'vindex/internal'], check=True)
    work = AREA / 'build' if work is None else work
    work.mkdir(parents=True, exist_ok=True)
    (work / 'go.mod').write_text('module github.com/transparency-dev/incubator/vindex/numeric-control\n\ngo 1.27.0\n\n'
                                 'require github.com/transparency-dev/incubator v0.0.0\n\n'
                                 f'replace github.com/transparency-dev/incubator => {public}\n')
    copyfile(SRC, work / 'main.go')
    copyfile(SRC.with_name('vindex_native_cold.go.in'), work / 'cold.go')
    cache = Path(os.environ.get('GOMODCACHE', Path.home() / 'go/pkg/mod'))
    go = cache / 'golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    if not go.is_file():
        go = which('go') or '/usr/local/go/bin/go'
    run([go, 'build', '-mod=mod', '-p', '4', '-o', 'native', '.'], cwd=work, check=True)
    return work / 'native'


def select(positions, cuts):
    old, end = cuts
    existing = [k for k, pp in positions.items() if pp[0] < old]
    late = [k for k, pp in positions.items() if pp[0] >= old]
    ranked = sorted(existing, key=lambda k: (-len(positions[k]), k))
    a, b = ranked[0], ranked[1]
    newcomer = min(late, key=lambda k: (-len(positions[k]), k))
    absent = '!!unregistered:numeric-window!!'
    require(absent not in positions, 'chosen absent control exists')
    p = positions[a][bisect_left(positions[a], old)//3]
    return [Window(a, 0, old//2), Window(a, p, old-1), Window(b, old//3, old+17),
            Window(b, old-5, end), Window(newcomer, old//7, end), Window(absent, 0, end),
            Window(a, old//5, old//5)], sorted((a, b, newcomer, absent))


def emit(case, binary):
    cuts = CASES[case]
    end = cuts[1]
    source = ORIGINAL / (case + str(end))
    out = AREA / case
    out.mkdir(exist_ok=True, parents=True)
    rows, labels, _, sample, _, _ = inputs(case, end)
    positions = defaultdict(list)
    for p, names in enumerate(labels):
        for name in set(names):
            positions[name.decode('ascii')].append(p)
    windows, wanted = select(positions, cuts)
    dates = [0, *json.loads((source / 'calendar').read_text())]
    public = {row['End']: row for row in map(json.loads, (source / 'upstream.jsonl').read_text().splitlines()) if row['End'] in cuts}
    db = ExternalAudit(source / 'dated', existing=True)
    frames = []
    start = 0
    rng = Random(9162)
    try:
        for n in cuts:
            epoch = dates.index(n)
            seen = sorted(k for k, pp in positions.items() if pp[0] < n)
            probes = list(wanted) + ['!', 'A', 'a', '~', '~~', '!!!!', 'z' * 1024]
            for k in rng.sample(seen, min(len(seen), 128)):
                probes.extend((k, k[:max(1, len(k)//2)], k[:1022] + '!~', k[:1022] + '~!'))
            queries = []
            previous = b''
            for q in sorted(set(probes)):
                r = numeric_endpoint(db, epoch, q.encode('ascii'))
                require(r is not None and previous <= r, 'numeric representatives violate monotonicity')
                previous = r
                queries.append(dict(Key=q, Endpoint=r.decode('ascii'), Windows=q in wanted))
            _, root = db.root(epoch)
            require(public[n]['Map'] == root.hex() and public[n]['Raw'] == sample.tree.at(n).root.hex(),
                    'source signature and prior external native oracle disagree')
            frames.append(dict(Rows=[b64encode(row).decode() for row in rows[start:n]], Queries=queries,
                               Map=root.hex(), Raw=public[n]['Raw']))
            start = n
    finally:
        db.close()
    origin = 'sum.golang.org' if case == 'go' else 'sabre'
    manifest = dict(Origin=origin, Frames=frames)
    wasm = config('go' if case == 'go' else 'sabre')[3]
    with TemporaryDirectory(dir=out) as work:
        native = run([binary, wasm, work], input=json.dumps(manifest).encode(), capture_output=True)
        if native.returncode:
            raise RuntimeError(native.stderr.decode())
    (out / 'responses.json').write_bytes(native.stdout)
    emitted = json.loads(native.stdout)
    traces = []
    indices = []
    for entry, n in zip(emitted, cuts, strict=True):
        require(entry['Size'] == n and entry['Map'] == public[n]['Map'] and entry['Raw'] == public[n]['Raw'],
                'native response against unexpected root')
        side, site = {}, {}
        db = ExternalAudit(source / 'dated', existing=True)
        try:
            for key, item in entry['Windows'].items():
                cursor = n
                value = db.lookup(dates.index(n), key.encode('ascii'))[0]
                packets = []
                entries = []
                for item64 in item['Pages'] or []:
                    body = b64decode(item64, validate=True)
                    p = Page.parse(body, 0, cursor)
                    require(fold(p.frontier(p.end)[0]) == value, 'wrong genuine backward page chain')
                    value = fold(p.peaks) if p.preceding else None
                    cursor = p.positions[0]
                    packets.append((body, cursor))
                    entries.append(p.positions)
                require(value is None, 'missing legacy page')
                side[key] = (b64decode(item['Keys'], validate=True), packets)
                site[key] = entries
        finally:
            db.close()
        traces.append(side)
        indices.append(site)
    bands = elementary(windows, cuts)
    plan, needs = page_plan(bands, cuts, traces)
    legal = [(0, 1) if w.hi <= cuts[0] else (1,) for w in bands]
    direct, chosen = two_frontiers(bands, cuts, traces)
    require(direct == plan.cost == union_bytes(needs, chosen), 'two native page frontiers differ from interval DP')
    best = min(union_bytes(needs, choices) for choices in product(*legal))
    require(best == plan.cost == union_bytes(needs, plan.choices), 'wrong minimum for literal verified responses')
    # Recover the result from *only the chosen point response and actually
    # demanded backward pages*; never read a skipped page or a different date.
    answers = []
    for i, (w, side) in enumerate(zip(bands, plan.choices, strict=True)):
        paid = needs[i][side]
        found = []
        for (body, _), pp in zip(traces[side][w.key][1], indices[side][w.key], strict=True):
            if ('values', w.key, body) not in paid:
                break
            found.extend(p for p in pp if w.lo <= p < w.hi)
        answers.append(tuple(sorted(found)))
    raw_bytes = hashes = returned = 0
    for w in windows:
        real = tuple(p for p in positions.get(w.key, []) if w.lo <= p < w.hi)
        chosen = [i for i, b in enumerate(bands) if b.key == w.key and w.lo <= b.lo and b.hi <= w.hi]
        hits = tuple(p for i in chosen for p in answers[i])
        require(hits == real, 'openings failed to reproduce the genuine mapper output')
        caller = sample.tree.at(w.hi)
        for s in {plan.choices[i] for i in chosen}:
            a, z = sorted((w.hi, cuts[s]))
            full = sample.tree.at(z)
            verify_consistency(a, z, sample.tree.at(a).root, full.root, consistency_path(full, a))
        hidden = []
        if hits:
            visit(w.hi, [(p, p+1) for p in hits], lambda l, width: hidden.append(caller.subroot(l, width)),
                  lambda p: None, lambda a, b: None)
        bodies = tuple(rows[p] for p in hits)
        proof_output = verify_raw_records(w.hi, caller.root, hits, bodies, tuple(hidden))
        require(proof_output == tuple(zip(hits, bodies)), 'genuine raw opening failed')
        raw_bytes += sum(map(len, bodies)); hashes += len(hidden); returned += len(bodies)
    # Exact best schedule which must retain a single eligible date per entire
    # original nonempty request, sharing all acquired native objects across it.
    nonempty = [w for w in windows if w.lo < w.hi]
    unsplit = None
    for colors in product(*[(0, 1) if w.hi <= cuts[0] else (1,) for w in nonempty]):
        paid = set()
        for w, side in zip(nonempty, colors, strict=True):
            for i, b in enumerate(bands):
                if w.key == b.key and w.lo <= b.lo and b.hi <= w.hi:
                    paid.update(needs[i][side])
        cost = sum(len(x[-1]) for x in paid)
        unsplit = min(cost, unsplit) if unsplit is not None else cost
    require(plan.cost <= unsplit, 'splitting unexpectedly cost more')
    report = dict(case=case, cutoff=cuts, signed_source_size=sample.signed_size, revision=REV,
                  source_policy_sha256=config('go' if case == 'go' else 'sabre')[1].policy.hex(),
                  native=[{k:v for k,v in r.items() if k != 'Windows'} for r in emitted], requests=len(windows),
                  elementary=len(bands), exact_control_masks=2**sum(len(v)==2 for v in legal), direct_two_frontiers_bytes=direct, paid_full_response_bytes=plan.cost,
                  all_new_bytes=union_bytes(needs,[1]*len(bands)), oldest_eligible_bytes=union_bytes(needs,[v[0] for v in legal]),
                  best_unsplit_bytes=unsplit, responses_per_view=[sum(1+len(p) for _,p in t.values()) for t in traces],
                  bands=[(w.key, w.lo, w.hi, cuts[s]) for w,s in zip(bands,plan.choices)],
                  full_query_raw_body_bytes=raw_bytes, per_query_raw_sibling_hashes=hashes, raw_occurrences_returned=returned)
    (out / 'result.json').write_text(json.dumps(report, indent=2)+'\n')
    print(case, {k: report[k] for k in ('cutoff','elementary','paid_full_response_bytes','all_new_bytes','best_unsplit_bytes','raw_occurrences_returned')}, flush=True)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', default=list(CASES))
    args = parser.parse_args()
    if any(case not in CASES for case in args.cases):
        parser.error('expected go or sabre')
    binary = build()
    for case in args.cases:
        emit(case, binary)
