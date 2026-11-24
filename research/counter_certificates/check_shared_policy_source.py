"""Verify simultaneous policy calendars on one genuine signed raw prefix using the original WASM runner."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import public
from check_ct_certified_service import policy as open_policy
from check_lifetime_fused_source import current
from check_shared_policy_postings import standalone
from compact_manifest_projection import natural
from monotone_graph import Reader
from multihead_repair_receiver import best_transport, transport
from packed_digit_runs import require
from shared_policy_postings import SharedPostings
import shared_manifest_source as carry
import shared_window_genesis as genesis
import shared_window_genesis_head as external


AREA = Path('tmp/common-policy-origins-2026-11-24')
COUNTER = Path(__file__).resolve().parent / 'ct_semantic_vm/policy_runtime/tests/counter.wat'


def variant(cases, name, replace=None):
    text = COUNTER.read_text()
    if replace:
        a, b = replace
        require(text.count(a) == 1, 'stateful diagnostic template changed')
        text = text.replace(a, b)
    wat = cases / (name + '.wat')
    wasm = cases / (name + '.wasm')
    wat.write_text(text)
    subprocess.run(['wat2wasm', wat, '-o', wasm], check=True)
    return wasm


def session(trust, host, notes, driver, modules, expected_ids, calendars, packet):
    tag, receipt, evidence, tape, claims = transport(packet)
    require(tag == b'MPsource' and len(modules) == len(calendars) == len(claims), 'wrong portfolio source')
    ids = [sha256(path.read_bytes()).digest() for path in modules]
    require(ids == list(expected_ids) and ids[0] == trust.policy, 'different original mapper or approved roster')
    with TemporaryDirectory() as scratch:
        original = Path(scratch) / 'original.receipt'
        original.write_bytes(receipt)
        sealed = carry.authenticate(trust, original, host)
    require(sealed.size == calendars[0][-1], 'different original cutoff')
    stream = SharedPostings(ids, calendars)
    frames = [[] for _ in ids]
    r = Reader(tape)
    with ExitStack() as stack:
        declare = [stack.enter_context(open_policy(driver, path, approved)) for path, approved in zip(modules, ids)]
        while stream.position < sealed.size:
            chunk = [r.take(natural(r)) for _ in range(min(32, sealed.size - stream.position))]
            projected = [fn(chunk) for fn in declare]
            for row, names in zip(chunk, zip(*projected, strict=True), strict=True):
                for j, output in stream.append(row, names).items():
                    frames[j].append(output)
    r.done()
    signed, _ = external.read_digest(trust.origin, sealed.size, stream.root(), evidence, notes)
    carry.check_frame_chain(sealed, frames[0])
    for claim, frame in zip(claims, frames, strict=True):
        require(claim == [v.statement() for v in frame], 'wrong original or secondary source statement')
    return frames, signed, stream


def main(case, n):
    s, source, signature = current(case, n)
    _, trust, wasm, driver, notes = public(case)
    base = AREA / (case + str(n))
    base.mkdir(parents=True, exist_ok=True)
    original_calendar = [view.size for view in s.views['ordinary'][1:]]
    c = variant(base, 'counter3')
    f = variant(base, 'counter5', ('(i32.const 3)', '(i32.const 5)'))
    sibling = variant(base, 'renamed3', ('(i32.add (i32.const 65)', '(i32.add (i32.const 88)'))
    modules = [wasm, c, f, sibling]
    ids = [sha256(path.read_bytes()).digest() for path in modules]
    require(len(set(ids)) == len(ids), 'portfolio needs genuinely distinct approved WASM bytecodes')
    calendars = [original_calendar, sorted({n // 3, n // 2, n}), sorted({n // 4, n // 2, n}),
                 sorted({n // 3, n // 2, n})]
    data = s.raw[:n]
    traces, originals, terms = [], [], []
    for path, code, calendar in zip(modules, ids, calendars, strict=True):
        # Entire separate Wasm instance and separate normalization for each historical baseline.
        with open_policy(driver, path, code) as run:
            output = run(data)
        orig, cells = standalone(code, calendar, data, output)
        traces.append(output)
        originals.append(orig)
        terms.append(cells)
    assert all(set(a) == set(b) for a, b in zip(traces[0], s.labels[:n], strict=True))
    evidence = external.prove(trust.origin, signature, s.tree, n, notes, digest_only=True)
    claims = [[m.statement() for m in rows] for rows in originals]
    values = [b'MPsource', source.read_bytes(), evidence, genesis.record_tape(data, 1), claims]
    packet, codec = best_transport(values)
    frames, external_size, stream = session(trust, s.host, notes, driver, modules, ids, calendars, packet)
    assert frames == originals
    def comparison(sides):
        u = set.union(*sides)
        return {kind: dict(global_distinct=sum(x[0] == kind for x in u),
                          per_policy_distinct=sum(sum(v[0] == kind for v in s) for s in sides))
                for kind in ('atom', 'carry', 'fold')}
    fair = comparison(terms)
    for kind, got in [('atom', stream.atoms), ('carry', stream.carries), ('fold', stream.folds)]:
        assert got == fair[kind]['global_distinct']
    # Preserve the original signature and primary CARRY. A dishonest secondary emission still fails locally.
    bad = [list(row) for row in claims]
    statement = bad[1][-1]
    bad[1][-1] = statement[:-1] + bytes([statement[-1] ^ 1])
    from public_repair_service import wire
    try:
        session(trust, s.host, notes, driver, modules, ids, calendars, wire([*values[:-1], bad]))
    except ValueError as err:
        assert 'secondary source' in str(err)
    else:
        raise AssertionError('accepted false secondary policy statement')
    try:
        session(trust, s.host, notes, driver, modules, ids[:2] + list(reversed(ids[2:])), calendars, packet)
    except ValueError as err:
        assert 'approved roster' in str(err)
    else:
        raise AssertionError('accepted an unapproved portfolio order')
    peak_working_terms = 0
    check = SharedPostings(ids, calendars)
    for r, labels in zip(data, zip(*traces, strict=True), strict=True):
        check.append(r, labels)
        nodes = set()
        stack = [v for role in check.roles for group in role.groups.values() for v in [group.latest, *group.peaks]]
        while stack:
            v = stack.pop()
            if v not in nodes:
                nodes.add(v)
                if v.ref is None:
                    stack.extend([v.left, v.right])
        peak_working_terms = max(peak_working_terms, len(nodes))
    (base / 'cold.bin').write_bytes(packet)
    report = dict(case=case, size=n, external_signed_size=external_size, raw_body_bytes=sum(map(len, data)),
                  original_source_sha256=sha256(values[1]).hexdigest(), packet=len(packet), codec=codec,
                  genuine_original_calendar=original_calendar, experimental_calendars=calendars[1:],
                  ids=[x.hex() for x in ids], input_rows=n, mapper_calls=len(ids) * n, raw_leaf_hashes=n,
                  raw_carries=stream.raw_joins, final_raw_joins=len(stream.raw_peaks) - 1,
                  frames=[len(f) for f in frames], references=[sum(len(m.rows) for m in f) for f in frames],
                  emitted_pairs=[sum(len(set(v)) for v in tr) for tr in traces],
                  primary_and_two_nonisomorphic=comparison(terms[:3]), includes_isomorphic_stress=fair,
                  prospective_fold_nodes=stream.potential, max_between_row_live_terms=peak_working_terms,
                  negatives=['changed non-original policy', 'wrong pinned roster order'])
    (base / 'checked.json').write_text(json.dumps(report, indent=2) + '\n')
    print(case, n, fair, packet[:3], len(packet), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=('go', 'sabre'))
    parser.add_argument('n', type=int)
    a = parser.parse_args()
    main(a.case, a.n)
