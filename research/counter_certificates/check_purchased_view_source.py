"""Compare single-view acquisition on certified historical records with strong sequential and cold controls."""

import argparse
from dataclasses import astuple
from hashlib import sha256
import json
from pathlib import Path
import resource
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from check_causal_cochange_origin import public
from check_extended_source_queries import native as ranked
from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_progressive_bi_source import cohort
from check_shared_window_service import wanted
from detached_graph_read import Trust
from historical_raw_prices import Archive
import external_prefix_caps as wire
from multihead_repair_receiver import best_transport, transport
from ordered_batch_reader import OrderedBatch
from ordered_view_evidence import OrderedView
from packed_digit_runs import require
from progressive_bi_source import cold_read
from purchased_view_cut import Terms, exact_raw, solve
import purchased_view_source as view
from reader_raw_cover import RawCover
import shared_window_genesis as genesis
import shared_window_genesis_head as signed_head
from shared_window_service import pack_questions


AREA = Path('tmp/purchased-view-2026-11-24')
SCRIPT = Path(__file__).resolve()


def fresh():
    fields, image, questions, mode, calendar_hash = wire.decode(Path('config').read_bytes())
    trust = Trust(*fields)
    host, notes = Path('host').resolve(), Path('notes').resolve()
    payload = Path('packet').read_bytes()
    start = perf_counter()
    cpu = process_time()
    initial = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        if mode == 'purchased':
            answers = view.cold(trust, image, host, notes, questions, payload)
        elif mode == 'public-calendar':
            tag, dates, evidence, layout, tape = transport(payload)
            require(tag == b'PRraw001' and sha256(wire.encode(dates)).digest() == calendar_hash,
                    'wrong local release calendar')
            _, _, count = genesis.public_request(dates, questions)
            rows = genesis.records(tape, layout, count)
            answers, _ = genesis.read_rows(trust, 'ordinary', dates, questions, evidence, rows,
                                           Path('driver').resolve(), Path('wasm').resolve(), notes, transport_batch=256)
        else:
            require(mode == 'registered', 'unknown cold source profile')
            mapper = Path('driver').resolve(), Path('wasm').resolve()
            answers = cold_read(trust, image, host, notes, mapper, questions, payload)
    except ValueError:
        print(json.dumps({'rejected': True}))
        return
    elapsed = perf_counter() - start
    final = resource.getrusage(resource.RUSAGE_CHILDREN)
    total = process_time() - cpu + final.ru_utime + final.ru_stime - initial.ru_utime - initial.ru_stime
    print(json.dumps(dict(answer=answer_hash(answers).hex(), seconds=elapsed, cpu=total)))


def stress_questions(case, n, data):
    # Deterministic stress intervals selected after screening 1,500 possible all-key windows
    # for hedging between the raw and native objectives on these same public corpora.
    lo, hi = {('go', 189): (147, 155), ('sabre', 464): (32, 250)}[case, n]
    e = len(data.views['ordinary']) - 1
    latest = data.views['ordinary'][e]
    keys = sorted({key for row in data.labels[:n] for key in row})
    return [[e, n, latest.raw, key, lo, hi, False, latest.mapping] for key in keys]


def run(case, n, modes):
    data, _, signed = current(case, n)
    _, _, wasm, driver, notes = public(case)
    cert = data.receipts['ordinary'].read_bytes()
    image = data.images['ordinary']
    dates = [v.size for v in data.views['ordinary'][1:]]
    folder = AREA / (case + str(n))
    folder.mkdir(parents=True, exist_ok=True)
    start = process_time()
    archive = Archive()
    for body in data.raw[:n]:
        archive.append(body)
    archive_cpu = process_time() - start
    calendar_hash = sha256(wire.encode(dates)).digest()
    for kind in modes:
        if kind == 'all-key-guard':
            qs = stress_questions(case, n, data)
        else:
            require(kind in ('standard', 'mixed'), 'unknown historical cohort')
            qs = cohort(data, kind)
        truth = tuple(wanted(data, qs))
        expected = answer_hash(truth).hex()
        packets = {}
        options = {}
        cache = {}
        tables = {}
        changed_extra = None
        for model in ('whole', 'record'):
            begin = process_time()
            batch = view.ArchivedBatch(data, qs, archive) if model == 'record' else OrderedBatch(data, qs)

            setup = process_time() - begin
            if model == 'record':
                ordinary = OrderedBatch(data, qs, raw_model='record')
                require(batch.pool == ordinary.pool and batch.hints == ordinary.hints and
                        batch.raw.encode(0) == ordinary.raw.encode(0), 'retained prices or original posting rank differs')
            sizes = data.views['ordinary']
            limit = max((q[2] for q in batch.qs), default=0)
            available = [e for e in range(1, batch.last.index + 1) if sizes[e].size >= limit]
            for epoch in available:
                begin = process_time()
                source = view.SingleCover(batch, epoch)
                compile_cpu = process_time() - begin
                terms = source.terms
                row = dict(raw_setup_cpu=setup, expr_compile_cpu=compile_cpu, original_native=source.original_terms,
                           pruned_native=len(terms.tree.nodes) if terms else 0,
                           participating_p=len((set(terms.purchases.values()) if terms else set()) | batch.pool),
                           copied_raw_prices=getattr(batch.raw, 'copied', None), plans={})
                timer = process_time()
                for method, raw, native, bought, vertices, arcs in source.plans():
                    plan_cpu = process_time() - timer
                    name = f'{model}/{epoch}/{method}'
                    body = source.pack(raw, native)
                    require(view.read(data.sources['ordinary'], data.trust, qs, body) == truth,
                            'joint acquisition changed a genuine historical answer')
                    if body not in cache:
                        cache[body] = best_transport([b'PRcold01', cert, signed, body])
                    packet, codec = cache[body]
                    stats = dict(raw=len(raw), native=len(native), acquired=len(bought), bytes=len(body),
                                 cold=len(packet), codec=codec, vertices=vertices, arcs=arcs, plan_cpu=plan_cpu)
                    options[name], row['plans'][method], packets[name] = stats, stats, packet
                    timer = process_time()
                plans = row['plans']
                require(all(plans['joint']['bytes'] <= s['bytes'] for s in plans.values()), 'dominated joint cut')
                if model == 'whole' and terms is not None:
                    root = batch.data.views['ordinary'][epoch]
                    full = OrderedView(data.ordinary, epoch, source.segments, range(root.size), batch.names, prune=False)
                    full_plan = solve(batch.raw, batch.pool, Terms.ordered(full).prune())
                    j = plans['joint']
                    require(len(full_plan.raw) + len(full_plan.native) == j['raw'] + j['native'],
                            'full original Patricia tree exposes a cheaper plan')
                    implicated = full_plan.used - batch.pool
                    if kind == 'all-key-guard' and implicated and changed_extra is None:
                        pos = min(implicated)
                        original = list(data.raw[:n])
                        original[pos] += b'!'
                        changed = RawCover(original, set())
                        changed_raw = exact_raw(changed, full_plan.bought)
                        changed_extra = source.pack(changed_raw, full_plan.native), pos
                tables[f'{model}/{epoch}'] = row
        native_object = ranked(data, 'ordinary', qs)
        packets['ranked-BI'], codec = best_transport(native_object)
        options['ranked-BI'] = dict(cold=len(packets['ranked-BI']), codec=codec)
        replay_choices = [best_transport([b'PBreplay1', cert, signed, [dates, l, genesis.record_tape(data.raw[:n], l)]])
                          for l in range(3)]
        packets['replay-BI'], codec = min(replay_choices, key=lambda v: len(v[0]))
        options['replay-BI'] = dict(cold=len(packets['replay-BI']), codec=codec)
        _, _, raw_count = genesis.public_request(dates, qs)
        evidence = signed_head.prove(data.trust.origin, signed, data.tree, raw_count, notes)
        plain = [best_transport([b'PRraw001', dates, evidence, l, genesis.record_tape(data.raw[:raw_count], l)])
                 for l in range(3)]
        packets['public-calendar'], codec = min(plain, key=lambda v: len(v[0]))
        options['public-calendar'] = dict(cold=len(packets['public-calendar']), codec=codec)
        checked = {}
        with TemporaryDirectory() as td:
            path = Path(td)
            for label, target in [('host', data.host), ('notes', notes), ('driver', driver), ('wasm', wasm)]:
                (path / label).symlink_to(Path(target).resolve())
            def read_packet(packet, requests, mode):
                (path / 'packet').write_bytes(packet)
                (path / 'config').write_bytes(wire.encode([astuple(data.trust), image, requests, mode, calendar_hash]))
                result = subprocess.run([sys.executable, SCRIPT, 'fresh'], cwd=path, capture_output=True)
                require(result.returncode == 0, result.stderr.decode(errors='replace'))
                return json.loads(result.stdout)
            for name, packet in packets.items():
                signature = sha256(packet).hexdigest()
                if signature not in checked:
                    mode = 'purchased' if '/' in name else 'public-calendar' if name == 'public-calendar' else 'registered'
                    result = read_packet(packet, qs, mode)
                    require(result.get('answer') == expected, 'cold reader changed original query result')
                    checked[signature] = result
                    (folder / (signature + '.cold')).write_bytes(packet)
                options[name].update(sha256=signature, fresh=checked[signature])
            best_joint = min((v for v in packets if v.endswith('/joint')), key=lambda v: len(packets[v]))
            selected = packets[best_joint]
            for col in (2, 7):
                wrong = [list(q) for q in qs]
                i = next(i for i, q in enumerate(qs) if q[1])
                wrong[i][col] = bytes(32)
                require(read_packet(selected, wrong, 'purchased').get('rejected'), 'accepted changed historical original pin')
            if kind == 'all-key-guard':
                require(changed_extra is not None, 'stress cohort lacks a purchased non-output that actually binds the root')
                body, _ = changed_extra
                payload, _ = best_transport([b'PRcold01', cert, signed, body])
                require(read_packet(payload, qs, 'purchased').get('rejected'), 'accepted changed non-output P leaf')
            if batch.pool:
                # Keep the authentic native program but supply no purchased rows.
                _, _, native, _, _, _ = next(source.plans())
                try:
                    view.read(data.sources['ordinary'], data.trust, qs, source.pack(b'S', native))
                except ValueError:
                    pass
                else:
                    raise AssertionError('accepted missing raw bodies')
        old = AREA.parent / 'shared-native-query-cut-2026-11-24' / (case + str(n) + '.json')
        match = None
        if old.exists():
            row = json.loads(old.read_text()).get(kind)
            if row and row['answer_sha256'] == expected and row['header_sha256'] == sha256(cert).hexdigest():
                match = dict(cold=row['cold_bytes'], packet=row['body_bytes'], pair=row['pair'], h=row['h'])
        report = dict(case=case, n=n, cohort=kind, queries=len(qs), output_positions=len(batch.pool),
                      unique_output_bytes=sum(len(data.raw[p]) for p in batch.pool), sha256=expected,
                      request_bytes=len(best_transport(pack_questions(qs))[0]),
                      record_archive=dict(setup_cpu=archive_cpu, nodes=len(archive.perfect),
                                          events=archive.credits.events, cascade_entries=archive.credits.entries),
                      public_calendar_sha256=calendar_hash.hex(),
                      rejected_non_output_p=changed_extra[1] if changed_extra is not None else None,
                      original_certificate=len(cert), original_certificate_sha256=sha256(cert).hexdigest(),
                      external_signed_size=data.sources['ordinary'][2], prior_two_views=match,
                      plans=tables, controls={k: v for k, v in options.items() if '/' not in k}, best=best_joint)
        (folder / (kind + '.json')).write_text(json.dumps(report, indent=2) + '\n')
        print(case, n, kind, len(qs), len(batch.pool), best_joint, options[best_joint]['cold'],
              {k: x['cold'] for k, x in options.items() if '/' not in k}, flush=True)


if __name__ == '__main__':
    if sys.argv[1:] == ['fresh']:
        fresh()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('case', choices=('go', 'sabre'))
        parser.add_argument('n', type=int)
        parser.add_argument('cohorts', nargs='*', default=['standard', 'mixed'])
        args = parser.parse_args()
        run(args.case, args.n, args.cohorts)
