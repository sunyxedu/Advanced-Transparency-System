"""Render the preserved measurements without selecting favorable endpoints."""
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
    for name, expected in meta['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == expected, name
    schemes = ['mmb','binary_flat','binary_nested','ternary_flat','ternary_nested']
    lengths = sorted({r['n'] for r in runs})

    def rows(n, scheme):
        result = [r for r in runs if r['n'] == n and r['scheme'] == scheme]
        assert len(result) == 3
        return result

    def field(n, scheme, key):
        return median(r[key] for r in rows(n,scheme))

    def query(n, scheme, selector, key):
        return median(next(q[key] for q in r['queries'] if all(q.get(k) == v for k,v in selector.items()))
                      for r in rows(n,scheme))

    out = [
        '# Delayed-radix native measurements, 2026-09-18', '',
        'The ternary nested candidate improves several measured costs, but does not',
        'dominate the preserved MMB comparator. Proof bandwidth and some small-update',
        'verification costs regress. This is not a demonstrated SOTA replacement.', '',
        f'Raw data: [75 complete runs]({source.name}), SHA-256',
        f'`{hashlib.sha256(source.read_bytes()).hexdigest()}`.', '',
        f'Measured source commit: `{meta["git_head"]}` (clean worktree at start).',
        f'CPU: {meta["cpu_model"]}, pinned to CPU {meta["cpu_affinity"][0]}.',
        'All profiles use SHA-384, eight-byte arbitrary-position source records,',
        'a root after every append, and all historical roots/nodes retained.',
        'Source record retention, signatures and transport are excluded symmetrically.',
        'The processes ran sequentially in a shuffled order. CPU affinity does not',
        'establish exclusive access to the host. Compiler, source and executable',
        'fingerprints, individual timings and allocated capacities are in the raw data.', '',
        'Every number below is the median of three runs. Each query mode uses 256',
        'positions/pairs and eight verification repetitions per run; seeds match',
        'between implementations. These are descriptive measurements, not confidence',
        'intervals or worst-case timings. Uniform historical queries choose the',
        'checkpoint uniformly first and then a valid position uniformly within it.', '',
        '## Append and retained history', '',
        'Payload charges all node digests, size fields, fixed child slots, and every',
        'checkpoint root identifier. It excludes unused Vec capacity; that separate',
        'allocated-byte counter is preserved in every raw row. Ternary nodes are',
        '88 bytes versus 80 for the binary candidate; this penalty is included.', '',
        '| Length | Implementation | Append us | Payload MiB | Largest observed internal hashes/append |',
        '| ---: | --- | ---: | ---: | ---: |',
    ]
    for n in lengths:
        for s in schemes:
            out.append(f'| {n:,} | {s} | {field(n,s,"append_ns_per_record")/1000:.3f} | '
                       f'{field(n,s,"retained_payload_bytes")/2**20:.2f} | {field(n,s,"max_append_hashes"):.0f} |')
    out += ['', 'The candidate lowers mean append time while its observed per-append hash',
            'maximum is larger. Neither averages nor these observed maxima establish',
            'a better worst-case constant. Record hashing is additional in every profile.', '',
            '## Current uniform inclusion', '',
            '| Length | Implementation | Proof bytes | Generate us | Verify us |',
            '| ---: | --- | ---: | ---: | ---: |']
    for n in lengths:
        for s in schemes:
            out.append(f'| {n:,} | {s} | {query(n,s,{"mode":"uniform"},"mean_logical_bytes"):.1f} | '
                       f'{query(n,s,{"mode":"uniform"},"generation_ns_per_query")/1000:.3f} | '
                       f'{query(n,s,{"mode":"uniform"},"verification_ns_per_query")/1000:.3f} |')
    out += ['', '## Historical and tip queries', '',
            '| Length | Implementation | Historical proof bytes | Historical verify us | Latest proof bytes | d=1 proof bytes | d=1 verify us |',
            '| ---: | --- | ---: | ---: | ---: | ---: | ---: |']
    for n in lengths:
        for s in ('mmb','binary_nested','ternary_nested'):
            out.append(f'| {n:,} | {s} | {query(n,s,{"mode":"historical_uniform"},"mean_logical_bytes"):.1f} | '
                       f'{query(n,s,{"mode":"historical_uniform"},"verification_ns_per_query")/1000:.3f} | '
                       f'{query(n,s,{"mode":"last"},"mean_logical_bytes"):.0f} | '
                       f'{query(n,s,{"delta":1},"mean_logical_bytes"):.1f} | '
                       f'{query(n,s,{"delta":1},"verification_ns_per_query")/1000:.3f} |')
    out += ['', 'First-record, fixed-recency-256, and increments 16, 1,024 and half the',
            'source length are also present in every raw row. No measured mode was',
            'discarded from the retained evidence.', '',
            '## Interpretation and limits', '',
            'The ternary nested profile has smaller retained payload and faster mean',
            'append and sampled historical verification at every tested length. Its',
            'historical proof bytes are larger at every tested length. At length',
            '1,000,003 its current uniform proof is about 1,687 bytes versus MMB\'s',
            '1,426; at length 531,441 its latest proof is 235 bytes versus 65.',
            'Single-append consistency also has larger proofs and mixed timing results.', '',
            'The binary-flat control produces the same trees and proof sizes as MMB,',
            'with a different manager and verifier implementation. Its timing spread',
            'shows why reductions in hash count alone are not sufficient evidence.',
            'All historical query semantics were retained; this is not a hot-key or',
            'restricted-position experiment.', '',
            'The comparison covers a materialized MMB history. The published compact',
            'mountain archive uses far fewer stored hashes and reconstructs bagging',
            'nodes for queries; it is not interchangeable with this comparator.',
            'Storage advantages over that representation have not been established.',
            'The logical proof formats include sizes and structural fields and do not',
            'represent a deployed network serializer. The older comparator retains',
            'its smaller one-bit closing programs; the candidate pays for bytecodes.', '',
            'The general-log SOTA goal remains open. A useful next step must address',
            'these bandwidth/storage comparisons or establish a stronger construction;',
            'selecting only the power-of-two endpoint would not justify a paper claim.', '']
    (HERE/'MEASUREMENTS.md').write_text('\n'.join(out))
    print('Verified measured source fingerprints and rendered all 75 runs.')


if __name__ == '__main__':
    main()
