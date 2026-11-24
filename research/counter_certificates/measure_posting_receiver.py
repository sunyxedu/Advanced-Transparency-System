"""Matched, isolated single-core CPU and memory measurement of actual old-posting witness programs."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from ctypes import CDLL
from itertools import product
import gc
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time_ns
import tracemalloc

import external_prefix_caps as cbor
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from posting_receive_cost import dates_frame, receive, transports, unpack, wrap
from streamed_brotli_input import decoder


AREA = Path('tmp/posting-receiver-cost-2026-11-24')
SCRIPTPATH = Path(__file__).resolve()
CASES = [('hot', 'github.com/hortonworks/cb-cli', 4, 5),
         ('aws', 'github.com/aws/aws-sdk-go', 0, 7),
         ('dense', 'gortc.io/stun', 3, 4),
         ('short', 'github.com/teambition/gear', 0, 1)]


def sources():
    from check_native_capacity_curve import verified_roots
    from vindex_signed_extension import AREA as source, CUTS
    roots, signed, note = verified_roots()
    refs = json.loads((source / 'all-multi-independent.json').read_bytes())
    responses = json.loads((source / 'all-multi-responses.json').read_bytes())
    mapped = cbor.decode((source / 'mapped.cbor').read_bytes())
    known = {}
    for label, key, _, _ in CASES:
        if label != 'dense':
            known[key.encode()] = [row['lookups'][key][0] for row in refs]
    dense = CASES[2][1]
    signed_lookups = source / 'reusable-native-panel'
    accepted, _ = cbor.decode((signed_lookups / 'confirmed.cbor').read_bytes())
    known[dense.encode()] = [v.hex() if v is not None else None for v in accepted[dense.encode()]]
    pins = [dict(Size=n, Raw=roots[n], Map=v['map']) for n, v in zip(CUTS, refs, strict=True)]
    for row in responses:
        row['Windows'] = {k.decode(): row['Windows'][k.decode()] for k in known if k != dense.encode()}
    with TemporaryDirectory() as td:
        pinfile = Path(td) / 'pins'
        pinfile.write_text(json.dumps(pins))
        pub = (source / 'all-multi-operator.pub').resolve()
        evidence = subprocess.check_output([(source / 'offline-native').resolve(), pub, pinfile],
                                          input=json.dumps(responses).encode(), cwd=td)
        checked = []
        with (signed_lookups / 'lookups.jsonl').open('rb') as src:
            for line in src:
                q = json.loads(line)
                if q['Key'] == dense and q['Date'] in CASES[2][2:]:
                    require(q['Value'] == known[dense.encode()][q['Date']], 'wrong dense control source')
                    checked.append(line)
        require(len(checked) == 2 and set(json.loads(v)['Date'] for v in checked) == set(CASES[2][2:]),
                'missing old or new native control')
        got = subprocess.check_output([(signed_lookups / 'native').resolve(), pub, pinfile],
                                      input=b''.join(checked), cwd=td)
        require(json.loads(got) == 2, 'native operator failed on dense control')
    return mapped[1], known, CUTS, dict(signed_input_size=signed, note_sha256=note,
                                       stock_keys_pages_next=json.loads(evidence), extra_native_dense_claims=2)


def prepare():
    from ct_semantic_index import varint
    from length_hidden_append import make as fixed
    from optimal_posting_guards import make as guarded
    from posting_append_controls import count_proof, known_count_proof, position_proofs
    from rank_page_cover import Directory
    from reusable_posting_controls import full_runs, typed_control
    import universal_posting_append as upa
    from vindex_history import leaf
    postings, roots, dates, provenance = sources()
    AREA.mkdir(parents=True, exist_ok=True)
    (AREA / 'origins.json').write_text(json.dumps(provenance, indent=2) + '\n')
    for tag, key, first, final in CASES:
        folder = AREA / tag
        folder.mkdir(exist_ok=True)
        ps = postings[key.encode()]
        src = Directory(TreeHash, True)
        for position in ps:
            src.append_leaf(leaf(position))
        n = bisect_left(ps, dates[first])
        root = bytes.fromhex(roots[key.encode()][first])
        cut = src.at(n)
        require(cut.root == root, 'initial posting sequence differs from its native pin')
        before = n
        releases = []
        physical_delta = bytearray()
        for i in range(first + 1, final + 1):
            after = bisect_left(ps, dates[i])
            expected = bytes.fromhex(roots[key.encode()][i])
            require(src.at(after).root == expected, 'incorrect issued native result')
            values = ps[before:after]
            releases.append([dates[i], values, expected])
            physical_delta.extend(varint(len(values)))
            prev = dates[i-1] - 1
            for value in values:
                physical_delta.extend(varint(value - prev - 1))
                prev = value
            before = after
        total = before - n
        require(total > 0, 'benchmark needs a real change')
        t = process_time_ns()
        cache = {}
        def best_wire(p):
            if p not in cache:
                options = transports(p)
                for wire, _ in options:
                    require(unpack(wire) == p, 'lossy control codec')
                cache[p] = min(options, key=lambda v: len(v[0]))
            return cache[p]
        def shapes(tree, k):
            return [('lha2', fixed(tree, ps, k)), ('gshape', guarded(tree, ps, k)),
                    ('nshape', guarded(tree, ps, k, ordinal_start=0))]
        ordinary = [('cnt', count_proof(cut, ps)), ('gcount', guarded(cut, ps, total, counted=True)),
                    ('ncount', guarded(cut, ps, total, counted=True, ordinal_start=0)),
                    ('upa-count', upa.make(cut, ps, total, counted=True))]
        gaps, ef = position_proofs(cut, ps, 0, dates[first])
        literal = [('gap', gaps), ('ef', ef), ('runs', full_runs(ps, n))]
        for _, p in ordinary + literal:
            seed = (upa.open_old(root, 0, dates[first], p) if p.startswith(b'UPA1') else typed_control(root, dates[first], p))
            require((seed.known_count if p.startswith(b'UPA1') else seed.n) == n, 'old independent reader failed')
        prior = shapes(cut, total)
        single = upa.make(cut, ps, total)
        bydate = []
        count = n
        for _, values, _ in releases:
            if values:
                bydate.append(shapes(src.at(count), len(values)))
                count += len(values)
        # With at most six nonempty dates here, test every combination of prior fixed
        # grammars, charging its length framing and actual whole-message codec.
        sequences = []
        for arrangement in product(*bydate):
            name = '/'.join(v[0] for v in arrangement)
            sequences.append((name, dates_frame([v[1] for v in arrangement])))
        arms = {'upa': ('upa', [('upa', single)]), 'stock-upa': ('stock-upa', [('upa', single)]),
                'counted': ('counted', ordinary), 'packed': ('packed', literal),
                'previous-once': ('fixed', prior), 'previous-per-date': ('each', sequences),
                'known-count': ('known', [('frontier', known_count_proof(cut))])}
        table = {}
        for arm, (mode, candidates) in arms.items():
            choices = []
            for source_name, raw in candidates:
                wire, codec = best_wire(raw)
                choices.append((len(wire), len(raw), source_name, codec, wire))
            size, decoded, name, codec, winner = min(choices)
            old_count = n if mode == 'known' else None
            finalroot, _ = receive(root, dates[first], releases, mode, winner, old_count)
            require(finalroot == releases[-1][-1], 'selected arm failed')
            (folder / (arm + '.cbor')).write_bytes(cbor.encode([root, dates[first], releases, mode, winner, old_count]))
            table[arm] = dict(bytes=size, raw_bytes=decoded, encoding=name, codec=codec,
                              candidate_count=len(choices), alternatives=(
                                  {nm: [w, sz, c] for w, sz, nm, c, _ in choices} if len(choices) < 20 else
                                  {nm: [w, sz, c] for w, sz, nm, c, _ in sorted(choices)[:5]}))
        wire, codec = best_wire(bytes(physical_delta))
        info = dict(key=key, n=n, new_occurrences=total, old_end=dates[first], dates=[v[0] for v in releases],
                    growth=[len(v[1]) for v in releases], old_runs=1 + sum(a+1 != b for a,b in zip(ps[:n],ps[1:n])),
                    delta_bytes=len(wire), delta_raw_bytes=len(physical_delta), delta_codec=codec,
                    candidate_generation_checks_and_codecs_cpu_ns=process_time_ns()-t, arms=table)
        (folder / 'prepared.json').write_text(json.dumps(info, indent=2) + '\n')
        print('prepared', tag, n, total, [(a,v['encoding'],v['bytes']) for a,v in table.items() if a!='stock-upa'], flush=True)


def producer(cpu):
    from ct_semantic_index import varint
    from length_hidden_append import make as fixed
    from optimal_posting_guards import make as guarded
    from ordered_positions import encode as ef_encode
    from posting_append_controls import count_proof, known_count_proof
    from rank_page_cover import Directory
    from reusable_posting_controls import full_runs
    import universal_posting_append as upa
    from vindex_history import leaf
    from vindex_signed_extension import AREA as files
    os.sched_setaffinity(0, {cpu})
    posts = cbor.decode((files / 'mapped.cbor').read_bytes())[1]
    result = {}
    for case, key, _, _ in CASES:
        folder = AREA / case
        inputs = json.loads((folder / 'prepared.json').read_text())
        ps = posts[key.encode()]
        archive = Directory(TreeHash, True)
        for p in ps:
            archive.append_leaf(leaf(p))
        def previous(tag, cut, k):
            if tag == 'lha2':
                return fixed(cut, ps, k)
            require(tag in ('gshape', 'nshape'), 'unknown past proof')
            return guarded(cut, ps, k, ordinal_start=0 if tag == 'nshape' else None)
        def build(arm, tag, n, end, growth):
            cut = archive.at(n)
            if arm == 'previous-per-date':
                tags = iter(tag.split('/'))
                output = []
                for k in growth:
                    if k:
                        output.append(previous(next(tags), archive.at(n), k))
                    n += k
                return dates_frame(output)
            total = sum(growth)
            if arm == 'previous-once':
                return previous(tag, cut, total)
            if tag in ('upa', 'upa-count'):
                return upa.make(cut, ps, total, counted=tag == 'upa-count')
            if tag == 'cnt':
                return count_proof(cut, ps)
            if tag in ('ncount', 'gcount'):
                return guarded(cut, ps, total, counted=True, ordinal_start=0 if tag == 'ncount' else None)
            if tag == 'runs':
                return full_runs(ps, n)
            if tag == 'gap':
                return b'GAP1' + b''.join(varint(ps[i] - (ps[i-1] if i else -1) - 1) for i in range(n))
            if tag == 'ef':
                return b'EFA1' + varint(n) + ef_encode(0, end, ps[:n])
            require(tag == 'frontier', 'missing selected conventional encoder')
            return known_count_proof(cut)
        result[case] = {}
        for arm, row in inputs['arms'].items():
            root, end, releases, _, actual, _ = cbor.decode((folder / (arm + '.cbor')).read_bytes())
            require(archive.at(inputs['n']).root == root, 'unexpected producer archive')
            raw = build(arm, row['encoding'], inputs['n'], end, inputs['growth'])
            require(wrap(raw, row['codec']) == actual, 'selected source program differs from receiver fixture')
            issue, compress = [], []
            for _ in range(15):
                t = process_time_ns()
                raw = build(arm, row['encoding'], inputs['n'], end, inputs['growth'])
                issue.append(process_time_ns() - t)
                t = process_time_ns()
                wrap(raw, row['codec'])
                compress.append(process_time_ns() - t)
            result[case][arm] = dict(median_native_generation_us=median(issue)/1e3,
                                     median_selected_transport_us=median(compress)/1e3)
    (AREA / 'producer.json').write_text(json.dumps(dict(cpu=cpu, cases=result), indent=2) + '\n')


def proc_memory():
    fields = {}
    for line in Path('/proc/self/status').read_text().splitlines():
        if line.startswith(('VmRSS:', 'VmHWM:')):
            fields[line[:5]] = int(line.split()[1])
    return fields


def worker(path, cpu):
    os.sched_setaffinity(0, {cpu})
    conf = cbor.decode(Path(path).read_bytes())
    root, old, releases, mode, wire, held = conf
    require((mode == 'known') == (held is not None), 'unnecessary external count')
    # The receiver receives only its own compressed wire and the publicly verified suffix/target dates.
    # No helper that reconstructs the original posting archive is imported in this process.
    decoder()
    gc.collect()
    CDLL(None).malloc_trim(0)
    Path('/proc/self/clear_refs').write_text('5')
    start = proc_memory()
    expected, words = receive(*conf)
    rss = proc_memory()
    require(expected == releases[-1][-1], 'different received root')
    tracemalloc.start()
    peaks = []
    for _ in range(3):
        gc.collect()
        tracemalloc.reset_peak()
        initial = tracemalloc.get_traced_memory()[0]
        receive(*conf)
        peaks.append(tracemalloc.get_traced_memory()[1] - initial)
    tracemalloc.stop()

    counts = [0, 0]
    original_leaf, original_join = TreeHash.leaf, TreeHash.join
    def leaf(value):
        counts[0] += 1
        return original_leaf(value)
    def join(left, right):
        counts[1] += 1
        return original_join(left, right)
    TreeHash.leaf, TreeHash.join = staticmethod(leaf), staticmethod(join)
    try:
        receive(*conf)
    finally:
        TreeHash.leaf, TreeHash.join = staticmethod(original_leaf), staticmethod(original_join)
    gc.disable()
    t = process_time_ns()
    for _ in range(5):
        receive(*conf)
    per = max(1, (process_time_ns() - t) // 5)
    loops = min(5000, max(1, 20_000_000 // per))
    print(json.dumps(dict(loops=loops, leaf_sha256=counts[0], pair_sha256=counts[1], sha256_blocks=counts[0]+2*counts[1],
                          peak_python_bytes=int(median(peaks)), resident_start_kib=start['VmRSS'],
                          increment_process_hwm_kib=max(0, rss['VmHWM']-start['VmHWM']),
                          max_retained_frontier_words=words)), flush=True)
    for line in sys.stdin:
        require(line.strip() == 'measure', 'unknown timing command')
        t = process_time_ns()
        for _ in range(loops):
            receive(*conf)
        print((process_time_ns()-t)/loops, flush=True)


def timed(cpu, rounds):
    require(cpu in os.sched_getaffinity(0) and rounds >= 3, 'unavailable requested CPU or insufficient repetitions')
    results = {}
    for tag, _, _, _ in CASES:
        folder = AREA / tag
        data = json.loads((folder / 'prepared.json').read_text())
        processes = {}
        observed = {}
        with TemporaryDirectory() as cwd:
            try:
                for arm in data['arms']:
                    path = (folder / (arm + '.cbor')).resolve()
                    p = subprocess.Popen([sys.executable, SCRIPTPATH, 'worker', str(path), str(cpu)],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=cwd)
                    processes[arm] = p
                    observed[arm] = json.loads(p.stdout.readline())
                    observed[arm]['cpu_ns_per_call'] = []
                rng = Random(1784)
                order = list(processes)
                for _ in range(rounds):
                    rng.shuffle(order)
                    for arm in order:
                        p = processes[arm]
                        p.stdin.write('measure\n')
                        p.stdin.flush()
                        observed[arm]['cpu_ns_per_call'].append(float(p.stdout.readline()))
            finally:
                for p in processes.values():
                    p.stdin.close()
                for p in processes.values():
                    require(p.wait() == 0, 'timing subprocess failed')
        for arm, obs in observed.items():
            values = sorted(obs['cpu_ns_per_call'])
            obs.update(median_us=median(values)/1e3, q1_us=values[len(values)//4]/1e3,
                       q3_us=values[3*len(values)//4]/1e3)
            data['arms'][arm].update(obs)
        results[tag] = data
        print(tag, [(arm, round(obs['median_us'],1)) for arm, obs in observed.items()], flush=True)
    model = next(line.split(':', 1)[-1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines()
                 if line.startswith('model name'))
    for row in results.values():
        arms = row['arms']
        strong = min(('counted', 'packed'), key=lambda k: arms[k]['bytes'])
        choices = ('upa', 'counted', 'packed', 'previous-once', 'previous-per-date', 'known-count')
        row['byte_winner_counted_or_complete'] = strong
        row['byte_winner_if_count_already_held'] = min(choices, key=lambda k: arms[k]['bytes'])
    metadata = dict(cpu=cpu, cpu_model=model, kernel=os.uname().release, rounds=rounds, python=sys.version, results=results)
    (AREA / 'measurements.json').write_text(json.dumps(metadata, indent=2) + '\n')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'worker':
        worker(sys.argv[2], int(sys.argv[3]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--cpu', type=int, default=74)
        parser.add_argument('--rounds', type=int, default=15)
        parser.add_argument('--timing-only', action='store_true')
        parser.add_argument('--producer-only', action='store_true')
        args = parser.parse_args()
        if not args.producer_only:
            if not args.timing_only:
                prepare()
            timed(args.cpu, args.rounds)
        producer(args.cpu)
