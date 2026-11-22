"""Verify delayed native checkpoints and measure the same, immediate, and adaptive eager schedules."""

import argparse
from array import array
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

from ct_cold_disclosure import TreeHash
from paced_prefix_moments import Reader, Writer, build
from prefix_moment_archive import G, P, MomentArchive, stride


def expect(typ, f):
    try:
        f()
    except typ:
        return
    raise AssertionError('malformed or uncommitted source unexpectedly available')


def simple(data, n, r):
    return array('Q', (sum(v * pow(G, i*j, P) for i, v in enumerate(data[:n])) % P for j in range(r)))


def test(root):
    rng = Random(9741)
    rows = [rng.randrange(P) for _ in range(1083)]
    rows[:6] = [0, P-1, P-2, 1, 0, 7]
    checks = states = delayed = 0
    for profile in ('dense', 'critical', 'linear'):
        for limit in (1, 5, 32, 65):
            reference = MomentArchive(limit, profile)
            for v in rows:
                reference.extend([v])
            for eager, matched in ((False, False), (True, False), (False, True)):
                path = root / f'{profile}-{limit}-{eager}-{matched}'
                with Writer(path, limit, profile, eager=eager, matched_tail=matched) as writer, Reader(path) as other:
                    expect(FileExistsError, lambda: Writer(path, limit, profile, eager=eager))
                    for n, v in enumerate(rows, 1):
                        writer.append(v)
                        assert other.size == writer.size == n
                        for (low, degree, width), band in zip(writer.specs, writer.metrics(), strict=True):
                            immediate = eager or (matched and low == 0)
                            slots = 2*band['ntt'] + band['ntt']*(band['ntt'].bit_length()-1) + degree
                            quota = (slots + width - 1) // width
                            assert band['job_slots'] == slots and band['quota'] == quota
                            assert band['last_slots'] <= (slots if immediate else quota)
                            assert band['last_writes'] <= band['last_slots']
                            assert band['setup_butterflies'] == (band['ntt']//2) * (band['ntt'].bit_length()-1)
                            assert band['completed'] in (max(0,n//width-1),n//width)
                            if n % width == 0:
                                assert band['completed'] == n//width - int(not immediate)
                            states += 1
                        sample = [(n, rng.randrange(limit+1)), (rng.randrange(n+1), rng.randrange(limit+1))]
                        if n <= 9:
                            sample.extend((n,r) for r in range(limit+1))
                        for m, r in sample:
                            actual, stats = other.prefix(m, r)
                            original, _ = reference.prefix(m, r)
                            assert actual == original
                            if m <= 9:
                                assert actual == simple(rows, m, r)
                            if r:
                                k = r.bit_length()-1
                                grid = stride(k, profile)
                                w = max(1,grid//2) if matched else grid
                                lag = not (eager or (matched and k == 0))
                                assert stats['anchor'] == max(0,m//w-int(lag))*w
                                assert stats['raw_words'] < (1+int(lag))*w
                                if matched:
                                    assert stats['raw_words'] < grid
                                delayed += int(lag and stats['raw_words'] >= w)
                            checks += 1
                    for invalid in (True, -1, P):
                        expect(ValueError, lambda: writer.append(invalid))
                    before = other.prefix(writer.size, limit)
                    expect(ValueError, lambda: other.prefix(writer.size+1, 1))
                    # All bands run before the raw publication marker. Even when
                    # a final marker write fails, old promised cells are immutable.
                    with patch('paced_prefix_moments.os.pwrite', side_effect=OSError('injected final marker failure')):
                        expect(OSError, lambda: writer.append(123))
                    assert other.size == len(rows) and before == other.prefix(len(rows), limit)
                    expect(ValueError, lambda: writer.append(17))
                with Reader(path) as cold:
                    for n in range(0,len(rows)+1,47):
                        assert cold.prefix(n,limit)[0] == reference.prefix(n,limit)[0]
                        checks += 1
    return dict(prefix_checks=checks, per_append_band_states=states, reads_in_extra_lag_block=delayed)


def summary(data):
    values = sorted(data)
    return dict(min=values[0], median=median(values), p99=values[(99*len(values)-1)//100], max=values[-1])


def timed_updates(rows, setter):
    elapsed = []
    for v in rows:
        t = perf_counter_ns()
        setter(v)
        elapsed.append(perf_counter_ns()-t)
    return elapsed


def bench(root, rows, limit, profile, rounds):
    rng = Random(235778)
    n = len(rows)
    queries = [(n, limit)]
    queries.extend((rng.randrange(n+1),rng.randrange(limit+1)) for _ in range(320))
    for k in range(limit.bit_length()):
        w = stride(k, profile)
        for head in (w,2*w-1,2*w,3*w-1,3*w,n-1):
            if 0 <= head <= n:
                queries.append((head, min(limit,(2<<k)-1)))
    eager = MomentArchive(limit,profile)
    start = perf_counter_ns()
    eager.extend(rows)
    bulk = perf_counter_ns()-start
    gold = [eager.prefix(m,r)[0] for m,r in queries]
    result = {}
    for method in ('paced', 'paced_matched', 'same_kernel_eager', 'adaptive_eager'):
        measurements = []
        for turn in range(rounds):
            path = root / f'{method}-{limit}-{profile}-{turn}'
            start = perf_counter_ns()
            if method == 'adaptive_eager':
                arch = MomentArchive(limit, profile)
                setup = perf_counter_ns()-start
                elapsed = timed_updates(rows, lambda v: arch.extend((v,)))
                totals = dict(archived_words=arch.words, raw_words=len(arch.raw))
            else:
                matched = method == 'paced_matched'
                arch = Writer(path, limit, profile, eager=method=='same_kernel_eager', matched_tail=matched)
                setup = perf_counter_ns()-start
                elapsed = timed_updates(rows, arch.append)
                bands = arch.metrics()
                quotas = [b['quota'] for b in bands]
                jobs = [b['job_slots'] for b in bands]
                # This maximum is the exact number of elementary steps the
                # implemented state machines perform at each original position.
                high = 0
                for i in range(1,n+1):
                    if method in ('paced','paced_matched'):
                        step = sum((b['job_slots'] if matched and low == 0 else min(b['quota'],
                                    max(0,b['job_slots'] - ((i-1)%w)*b['quota'])))
                                   for b,(low,_,w) in zip(bands,arch.specs,strict=True) if i>w or (matched and low==0))
                    else:
                        step = sum(b['job_slots'] for b,(_,_,w) in zip(bands,arch.specs,strict=True) if i%w==0)
                    high = max(high,step)
                totals = dict(archived_words=sum((path/f'band{k}').stat().st_size//8 for k in range(len(bands))),
                              raw_words=n, quota_per_band=quotas, slots_per_job=jobs,
                              actual_max_step_slots=high, actual_total_slots=sum(b['total_slots'] for b in bands),
                              setup_transform_butterflies=sum(b['setup_butterflies'] for b in bands),
                              native_buffer_words=sum(b['native_buffer_words'] for b in bands))
                arch.close()
                arch = Reader(path)
            tails = []
            comparisons = dict(shorter=0, same=0, longer=0)
            start = perf_counter_ns()
            for (m,r), expected in zip(queries,gold,strict=True):
                actual, stats = arch.prefix(m,r)
                assert actual == expected
                tail = stats if method=='adaptive_eager' else stats['raw_words']
                tails.append(tail)
                baseline = m % stride(r.bit_length()-1,profile) if r else 0
                comparisons['shorter' if tail < baseline else 'longer' if tail > baseline else 'same'] += 1
                if method == 'paced_matched' and r:
                    assert tail < stride(r.bit_length()-1,profile)
            read_ns = perf_counter_ns()-start
            if isinstance(arch,Reader):
                arch.close()
            measurements.append(dict(setup_ns=setup, actual_append_ns=summary(elapsed), total_append_ns=sum(elapsed),
                                     cold_queries_ns=read_ns, raw_tail_words=summary(tails),
                                     total_raw_tail_words=sum(tails), tail_vs_eager=comparisons, **totals))
        result[method]=measurements
    return dict(records=n, max_degree=limit, profile=profile, verified_queries_per_method_run=len(queries),
                bulk_native_adaptive_eager_ns=bulk, results=result)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',action='store_true')
    parser.add_argument('--corpus',type=Path)
    parser.add_argument('--verifier',type=Path)
    parser.add_argument('--ct-log')
    parser.add_argument('--degree',type=int,default=255)
    parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--profile',choices=('linear','dense','critical'),default='linear')
    args=parser.parse_args()
    if args.build:
        build()
    with TemporaryDirectory() as directory:
        if args.corpus:
            from source_public_sample import load
            data=args.corpus.read_bytes()
            sample=load(data,args.verifier,args.ct_log)
            assert sample.base==0
            rows=array('Q',(int.from_bytes(TreeHash.leaf(v)[:7],'little') for v in sample.rows))
            report=bench(Path(directory),rows,args.degree,args.profile,args.rounds)
            report.update(signed_size=sample.signed_size, corpus_sha256=sha256(data).hexdigest(),
                          native_root=sample.tree.at(len(rows)).root.hex(), field_input='first seven LE bytes of each original RFC leaf digest')
        else:
            report=test(Path(directory))
    print(json.dumps(report,sort_keys=True))
