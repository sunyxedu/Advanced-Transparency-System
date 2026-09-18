"""Preserve the compact-storage comparison, including reconstruction costs."""
import hashlib
import json
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent


def main():
    source = HERE/'measurements-2026-09-18.json'
    data = json.loads(source.read_text())
    runs, meta = data['runs'], data['metadata']
    assert len(runs) == 75 and 'finished_utc' in meta
    for name, digest in meta['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == digest, name
    lengths = sorted({r['n'] for r in runs})
    schemes = ['mmb','binary_flat','binary_nested','ternary_flat','ternary_nested']

    def rows(n,s):
        rs = [r for r in runs if r['n'] == n and r['scheme'] == s]
        assert len(rs) == 3
        return rs
    def field(n,s,key):
        return median(r[key] for r in rows(n,s))
    def root(n,s,key):
        return median(r['root_lookup'][key] for r in rows(n,s))
    def query(n,s,fmt,selector,key):
        return median(next(q[key] for q in r['queries'] if q['format'] == fmt
                           and all(q.get(k) == v for k,v in selector.items())) for r in rows(n,s))
    out = ['# Compact archive measurements, 2026-09-18', '',
           'The stronger compact comparison confirms a storage/CPU/bandwidth tradeoff.',
           'Ternary profiles retain about 25% fewer mountain digests than binary ones,',
           'but canonical historical proofs remain larger. Canonical encoding saves',
           'structural bytes by increasing verifier work. No SOTA dominance is established.', '',
           f'Raw evidence: [all 75 runs]({source.name}), SHA-256',
           f'`{hashlib.sha256(source.read_bytes()).hexdigest()}`.', '',
           f'Measured commit: `{meta["git_head"]}`; worktree clean at start.',
           f'Host: {meta["cpu_model"]}; one pinned CPU, sequential shuffled runs.',
           'Settings match the preceding materialized comparison: SHA-384, eight-byte',
           'records, three repetitions, 256 queries per mode and eight verification',
           'repetitions. Reported values are medians of runs, not confidence intervals.',
           'The raw metadata preserves source/compiler/executable fingerprints.', '',
           '## Storage and root access', '',
           'All entries except `mmb` use mountain-only storage. The `mmb` row is the',
           'preserved materialized reference, included to expose the reconstruction',
           'cost rather than to serve as the only storage comparator. Digest payload',
           'excludes records, signatures, allocator bookkeeping and unused capacity.',
           'Allocated bytes additionally charge Vec capacity and all live manager',
           'and public-program buffers. Compact histories retain no root array.', '',
           '| Length | Profile | Append us | Digest/node payload MiB | Allocated MiB | Historical root us |',
           '| ---: | --- | ---: | ---: | ---: | ---: |']
    for n in lengths:
        for s in schemes:
            out.append(f'| {n:,} | {s} | {field(n,s,"append_ns_per_record")/1000:.3f} | '
                       f'{field(n,s,"retained_payload_bytes")/2**20:.2f} | '
                       f'{field(n,s,"allocated_bytes")/2**20:.2f} | '
                       f'{root(n,s,"historical_ns_per_root")/1000:.3f} |')
    out += ['', 'The 25% leading payload reduction is the standard binary-versus-ternary',
            'perfect-tree node-count saving. The exact formulas are in [README.md](README.md).',
            'It is not a sublinear-space result or, by itself, a research novelty.', '',
            '## Historical inclusion, both formats', '',
            'Public checkpoint preparation is outside the query timers and measured',
            'above. Generation includes all query-local shape work and bagging-hash',
            'reconstruction. Canonical verification includes independent shape derivation.',
            'Historical endpoints are sampled uniformly, then positions uniformly within',
            'each endpoint. Every measured proof is checked.', '',
            '| Length | Compact profile | Sized bytes | Sized generate us | Sized verify us | Canonical bytes | Canonical generate us | Canonical verify us |',
            '| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for n in lengths:
        for s in schemes[1:]:
            values = []
            for fmt in ('sized','canonical'):
                values += [f'{query(n,s,fmt,{"mode":"historical_uniform"},"mean_logical_bytes"):.1f}',
                           f'{query(n,s,fmt,{"mode":"historical_uniform"},"generation_ns_per_query")/1000:.3f}',
                           f'{query(n,s,fmt,{"mode":"historical_uniform"},"verification_ns_per_query")/1000:.3f}']
            out.append(f'| {n:,} | {s} | '+' | '.join(values)+' |')
    out += ['', '## Short queries still pay for canonical topology', '',
            '| Length | Compact profile | Latest sized verify us | Latest canonical verify us | d=1 sized bytes | d=1 canonical bytes | d=1 sized verify us | d=1 canonical verify us |',
            '| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for n in lengths:
        for s in ('binary_flat','binary_nested','ternary_nested'):
            values = [f'{query(n,s,fmt,{"mode":"last"},"verification_ns_per_query")/1000:.3f}' for fmt in ('sized','canonical')]
            values += [f'{query(n,s,fmt,{"delta":1},"mean_logical_bytes"):.1f}' for fmt in ('sized','canonical')]
            values += [f'{query(n,s,fmt,{"delta":1},"verification_ns_per_query")/1000:.3f}' for fmt in ('sized','canonical')]
            out.append(f'| {n:,} | {s} | '+' | '.join(values)+' |')
    out += ['', 'All current-uniform, first-record, fixed-recency-256, and larger-increment',
            'results remain in the raw evidence. No workload was removed after observing',
            'its result. The previous materialized evidence has not been overwritten.', '',
            '## Decision', '',
            'This closes the missing compact-storage comparison for these prototypes.',
            'It does not close the full research goal. Both encodings expose a remaining',
            'obligation: sized proofs transmit structural fields, while the current',
            'canonical verifier rebuilds metadata for the complete historical endpoint',
            'even when the proof concerns one recent item or one append. Compact',
            'historical proof generation also reconstructs hashes absent from the archive.', '',
            'A continuation should distinguish removing that query-local metadata cost',
            'from removing historical hash reconstruction. Speeding up the former alone',
            'does not make compact proof generation O(log recency) or O(log increment).',
            'The general-log SOTA goal remains active, with no novelty claim for arity',
            'selection, mountain-only storage or omitting publicly determined fields.', '']
    (HERE/'MEASUREMENTS.md').write_text('\n'.join(out))
    print('Verified both code trees and summarized all 75 compact comparison runs.')


if __name__ == '__main__':
    main()
