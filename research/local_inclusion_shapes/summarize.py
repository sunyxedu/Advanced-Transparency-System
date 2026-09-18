"""Summarize paired client measurements without changing the measured sources."""
import hashlib
import json
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PROFILES = ('flat', 'nested0', 'nested8')
MODES = ('first', 'uniform', 'historical_uniform', 'last',
         'recency_2', 'recency_16', 'recency_256')


def main():
    source = HERE/'measurements-2026-09-18.json'
    data = json.loads(source.read_text())
    runs, meta = data['runs'], data['metadata']
    assert len(runs) == 45 and 'finished_utc' in meta
    assert meta['git_status'] == '' and meta['record_bytes'] == 8
    for name, digest in meta['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == digest, name
    lengths = sorted({r['n'] for r in runs})
    assert len(lengths) == 5
    for run in runs:
        assert tuple(q['mode'] for q in run['queries']) == MODES
        for q in run['queries']:
            assert q['samples'] == 256 and q['verification_repetitions'] == 8
            assert abs(q['mean_sized_bytes']-8-57*q['mean_siblings']) < 1e-8
            assert abs(q['mean_canonical_bytes']-8-48*q['mean_siblings']) < 1e-8
            assert q['max_far_selections'] <= 1 and q['max_selection_probes'] <= 6

    def queries(n, profile, mode):
        group = [r for r in runs if r['n'] == n and r['profile'] == profile]
        assert len(group) == 3 and {r['repetition'] for r in group} == {0, 1, 2}
        return [next(q for q in r['queries'] if q['mode'] == mode) for r in group]

    def value(n, profile, mode, key):
        return median(q[key] for q in queries(n, profile, mode))

    def ratio(n, profile, mode, numerator, denominator):
        return median(q[numerator]/q[denominator] for q in queries(n, profile, mode))

    sized = 'sized_verification_ns'
    reconstructed = 'reconstructed_canonical_verification_ns'
    direct = 'direct_canonical_verification_ns'
    hist_speed = [ratio(n, p, 'historical_uniform', reconstructed, direct)
                  for n in lengths for p in PROFILES]
    hist_overhead = [ratio(n, p, 'historical_uniform', direct, sized)-1
                     for n in lengths for p in PROFILES]
    latest_speed = [ratio(n, p, 'last', reconstructed, direct)
                    for n in lengths for p in PROFILES]
    out = ['# Direct canonical inclusion measurements, 2026-09-18', '',
           'Direct path arithmetic removes most of the extra cost of our previous',
           'full-endpoint canonical verifier. It remains close to, and usually slower',
           'than, the verifier that receives explicit sizes and directions. These',
           'results do not establish a new cryptographic construction or SOTA dominance.', '',
           f'Raw evidence: [all 45 runs]({source.name}), SHA-256',
           f'`{hashlib.sha256(source.read_bytes()).hexdigest()}`.', '',
           f'Measured commit: `{meta["git_head"]}`; worktree clean at start.',
           f'Host: {meta["cpu_model"]}; sequential shuffled processes on one pinned CPU.',
           'SHA-384, eight-byte records, three repetitions, 256 queries per mode,',
           'eight verification repetitions. Method order rotates across seeds.',
           'Times below are medians of runs, not confidence intervals. The two',
           'canonical verifiers receive the identical digest vector, checkpoint',
           'and record. Source append, proof generation, checkpoint lookup, program',
           'compilation, parsing and signatures are excluded from client timers.', '',
           '## Uniform historical inclusion', '',
           'Each query chooses a historical length uniformly, then a position',
           'uniformly within that length. No checkpoint or query cache is used.',
           'The source archive and all hashes are unchanged between the methods.', '',
           '| Maximum length | Topology | Sized bytes | Canonical bytes | Sized us | Reconstructed canonical us | Direct canonical us | Direct shape us |',
           '| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for n in lengths:
        for profile in PROFILES:
            vals = [f'{value(n, profile, "historical_uniform", k):.1f}'
                    for k in ('mean_sized_bytes', 'mean_canonical_bytes')]
            vals += [f'{value(n, profile, "historical_uniform", k)/1000:.3f}'
                     for k in (sized, reconstructed, direct, 'direct_shape_ns')]
            out.append(f'| {n:,} | {profile} | '+' | '.join(vals)+' |')
    out += ['',
            f'Across these 15 cells, median paired reconstructed/direct speed ratios',
            f'range from {min(hist_speed):.2f} to {max(hist_speed):.2f}. Median paired',
            f'direct/sized overhead ranges from {100*min(hist_overhead):.1f}% to',
            f'{100*max(hist_overhead):.1f}%. The comparisons are against local Rust',
            'implementations; the authors\' MMB implementation was not benchmarked.', '',
            'Sized logical proofs use 8 + 57K bytes for K siblings. Both canonical',
            'methods use 8 + 48K bytes. Direct path arithmetic saves no additional',
            'bytes over the previous canonical format; it computes the missing',
            'public structure more efficiently. This is a logical in-memory format',
            'comparison, not a serialized network-protocol benchmark.', '',
            '## Latest-record inclusion', '',
            '| Length | Topology | Canonical bytes | Sized us | Reconstructed canonical us | Direct canonical us | Direct shape ns |',
            '| ---: | --- | ---: | ---: | ---: | ---: | ---: |']
    for n in lengths:
        for profile in PROFILES:
            vals = [f'{value(n, profile, "last", "mean_canonical_bytes"):.0f}']
            vals += [f'{value(n, profile, "last", k)/1000:.3f}'
                     for k in (sized, reconstructed, direct)]
            vals += [f'{value(n, profile, "last", "direct_shape_ns"):.1f}']
            out.append(f'| {n:,} | {profile} | '+' | '.join(vals)+' |')
    out += ['',
            f'Median paired reconstructed/direct speed ratios range from',
            f'{min(latest_speed):.2f} to {max(latest_speed):.2f} here. These cells',
            'isolate short-proof behavior and are not substituted for arbitrary',
            'historical queries in the general-log comparison.', '',
            'The raw file also retains every first-record, current-uniform and',
            'fixed-recency (2, 16, 256) result. The path-only time is measured',
            'separately; subtracting it from independently measured total times',
            'would not produce a reliable isolated hashing measurement.', '',
            '## Scope and next obligation', '',
            'The direct verifier uses no compiled public-program heap allocation.',
            'It still uses executable code and a temporary O(proof length) path.',
            'The recorded zero program bytes must not be read as zero client memory.',
            'Portable selection takes at most six partition steps at the admitted',
            'u64 capacity; the unbounded analysis charges O(log word bits).', '',
            'This stage validates the implementation of a query-local shape',
            'algorithm. It does not accelerate prefix consistency verification,',
            'compact historical root lookup, or the reconstruction of bagging hashes',
            'during proof generation. Records are eight bytes in this benchmark;',
            'no end-to-end CT deployment performance or concrete post-quantum security',
            'level follows. Neither omitted structural fields nor arithmetic indexing',
            'alone is being claimed as sufficient novelty for the research goal.', '',
            'The general transparency-log SOTA goal remains open.', '']
    (HERE/'MEASUREMENTS.md').write_text('\n'.join(out))
    print('Verified measured source fingerprints and summarized all 45 paired runs.')


if __name__ == '__main__':
    main()
