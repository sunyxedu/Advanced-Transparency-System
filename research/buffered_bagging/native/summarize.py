"""Validate provenance and report paired native measurements without a winner label."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import statistics

REPO = Path(__file__).resolve().parents[3]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('measurements',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    data = json.loads(args.measurements.read_text())
    meta = data['metadata']
    assert meta.get('finished_utc') and meta['source_verified_after_run']
    for name,digest in meta['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == digest,name
    expected = len(meta['schemes'])*len(meta['lengths'])*meta['repetitions']
    assert len(data['runs']) == expected
    keys = {(r['ternary_levels'],r['mode'],r['n'],r['repetition']) for r in data['runs']}
    assert len(keys) == expected
    groups = defaultdict(list)
    for r in data['runs']:
        assert r['node_bytes'] == [48,72,80]
        assert sum(r['node_counts']) == r['nodes']
        assert r['internal_hashes']+r['n'] == r['nodes']
        assert sum(n*b for n,b in zip(r['node_counts'],r['node_bytes']))+8*r['n'] == r['retained_payload_bytes']
        assert len(r['queries']) == 11
        groups[(r['n'],r['ternary_levels'],r['mode'])].append(r)
    baselines = {(r['n'],r['repetition']):r for r in data['runs'] if (r['ternary_levels'],r['mode']) == (0,'flat')}
    summaries = []
    for (n,levels,mode),rows in sorted(groups.items()):
        assert len(rows) == meta['repetitions']
        for key in ['nodes','node_counts','node_capacities','internal_hashes','retained_payload_bytes','allocated_bytes','root_digest','max_append_hashes']:
            assert all(r[key] == rows[0][key] for r in rows),key
        ratios = lambda field: [r[field]/baselines[(n,r['repetition'])][field] for r in rows]
        row = {'n':n,'ternary_levels':levels,'mode':mode,
               'append_ns_median':statistics.median(r['append_ns_per_record'] for r in rows),
               'append_time_ratio_median':statistics.median(ratios('append_ns_per_record')),
               'retained_payload_bytes':rows[0]['retained_payload_bytes'],
               'allocated_bytes':rows[0]['allocated_bytes'],
               'payload_ratio':ratios('retained_payload_bytes')[0],
               'allocation_ratio':ratios('allocated_bytes')[0],
               'internal_hashes_per_append':rows[0]['internal_hashes']/n,
               'max_append_hashes':rows[0]['max_append_hashes'],'queries':[]}
        for i,example in enumerate(rows[0]['queries']):
            label = example.get('mode',str(example.get('delta')))
            values = [r['queries'][i] for r in rows]
            controls = [baselines[(n,r['repetition'])]['queries'][i] for r in rows]
            assert all(x['query'] == example['query'] and x.get('mode',str(x.get('delta'))) == label for x in values+controls)
            q = {'query':example['query'],'mode_or_delta':label,
                 'mean_logical_bytes':statistics.mean(x['mean_logical_bytes'] for x in values)}
            for field,short in [('mean_logical_bytes','bytes'),('generation_ns_per_query','generation'),('verification_ns_per_query','verification')]:
                paired = [x[field]/y[field] for x,y in zip(values,controls)]
                q[short+'_ratio_median'] = statistics.median(paired)
                q[short+'_ratio_min_max'] = [min(paired),max(paired)]
            q['generation_ns_median'] = statistics.median(x['generation_ns_per_query'] for x in values)
            q['verification_ns_median'] = statistics.median(x['verification_ns_per_query'] for x in values)
            row['queries'].append(q)
        summaries.append(row)
        historical = next(x for x in row['queries'] if x['mode_or_delta'] == 'historical_uniform')
        d1 = next(x for x in row['queries'] if x['query'] == 'consistency' and x['mode_or_delta'] == '1')
        print(n,levels,mode,'append',round(row['append_time_ratio_median'],3),'payload',round(row['payload_ratio'],3),
              'alloc',round(row['allocation_ratio'],3),'history_B,V',round(historical['bytes_ratio_median'],3),round(historical['verification_ratio_median'],3),
              'd1_B,V',round(d1['bytes_ratio_median'],3),round(d1['verification_ratio_median'],3))
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing summary')
    result = {'measurements_sha256':hashlib.sha256(args.measurements.read_bytes()).hexdigest(),
              'source_commit':meta['git_head'],'runs':expected,
              'comparison':'same packed storage and verifier, binary flat MMB is the denominator; three paired repetitions are descriptive, not a significance test',
              'summaries':summaries}
    args.output.write_text(json.dumps(result,indent=2)+'\n')


if __name__ == '__main__':
    main()
