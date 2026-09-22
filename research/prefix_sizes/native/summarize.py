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
    keys = {(r['low_radix'],r['low_levels'],r['mode'],r['n'],r['repetition']) for r in data['runs']}
    assert len(keys) == expected
    groups = defaultdict(list)
    for r in data['runs']:
        assert r['node_bytes'] == [48,72,80,88]
        assert sum(r['node_counts']) == r['nodes']
        assert r['internal_hashes']+r['n'] == r['nodes']
        assert sum(n*b for n,b in zip(r['node_counts'],r['node_bytes']))+8*r['n'] == r['retained_payload_bytes']
        assert len(r['queries']) == 11
        assert r['branch_compression_blocks'] == r['node_counts'][1]+2*sum(r['node_counts'][2:])
        assert r['checkpoint_wrapper_blocks'] == r['n']
        for q in r['queries']:
            if q['query'] == 'inclusion':
                expected_blocks = q['mean_siblings'] if r['low_radix']==3 else (q['mean_siblings']+q['mean_branches'])/2
                assert q['mean_branch_blocks'] == expected_blocks
                assert q['mean_logical_bytes'] == 8+56*q['mean_siblings']+q['mean_branches']
                assert q['wrapper_blocks'] == 1
            elif r['low_radix'] in (2,4):
                program_length = q['mean_logical_bytes']-24-56*q['mean_cut']
                assert q['mean_closure_blocks'] == (program_length-2)/2
                assert q['wrapper_blocks'] == 2
        groups[(r['n'],r['low_radix'],r['low_levels'],r['mode'])].append(r)
    baselines = {(r['n'],r['repetition']):r for r in data['runs'] if (r['low_radix'],r['low_levels'],r['mode']) == (2,0,'flat')}
    preserved_path = REPO/'research/buffered_bagging/native/measurements-2026-09-22.json'
    preserved = json.loads(preserved_path.read_text())
    prior = {(r['n'],r['ternary_levels'],r['mode'],r['repetition']):r for r in preserved['runs']}
    crosschecked = 0
    if meta['record_bytes'] == preserved['metadata']['record_bytes']:
        for r in data['runs']:
            if r['low_radix'] not in (2,3):
                continue
            key = (r['n'],r['low_levels'],r['mode'],r['repetition'])
            if key not in prior:
                continue
            old = prior[key]
            assert r['node_counts'][:3] == old['node_counts'] and r['node_counts'][3] == 0
            for field in ('retained_payload_bytes','internal_hashes','stack_ops','max_stack_ops'):
                assert r[field] == old[field],field
            for x,y in zip(r['queries'],old['queries']):
                for field in ('mean_logical_bytes','mean_siblings','mean_branches','mean_cut','mean_generation_node_visits'):
                    if field in x:
                        assert x[field] == y[field],field
            crosschecked += 1
    summaries = []
    for (n,radix,levels,mode),rows in sorted(groups.items()):
        assert len(rows) == meta['repetitions']
        for key in ['nodes','node_counts','node_capacities','internal_hashes','retained_payload_bytes','allocated_bytes','root_digest','max_append_hashes','branch_compression_blocks','checkpoint_wrapper_blocks','leaf_compression_blocks']:
            assert all(r[key] == rows[0][key] for r in rows),key
        ratios = lambda field: [r[field]/baselines[(n,r['repetition'])][field] for r in rows]
        row = {'n':n,'low_radix':radix,'low_levels':levels,'mode':mode,
               'append_ns_median':statistics.median(r['append_ns_per_record'] for r in rows),
               'append_time_ratio_median':statistics.median(ratios('append_ns_per_record')),
               'retained_payload_bytes':rows[0]['retained_payload_bytes'],
               'allocated_bytes':rows[0]['allocated_bytes'],
               'payload_ratio':ratios('retained_payload_bytes')[0],
               'allocation_ratio':ratios('allocated_bytes')[0],
               'internal_hashes_per_append':rows[0]['internal_hashes']/n,
               'max_append_hashes':rows[0]['max_append_hashes'],
               'branch_and_wrapper_blocks_per_append':(rows[0]['branch_compression_blocks']+n)/n,
               'historical_checkpoint_lookup_ns_median':statistics.median(r['checkpoint_lookup']['historical_checkpoint_ns_per_query'] for r in rows),
               'append_time_ratio_min_max':[min(ratios('append_ns_per_record')),max(ratios('append_ns_per_record'))],
               'queries':[]}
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
        print(n,radix,levels,mode,'append',round(row['append_time_ratio_median'],3),'payload',round(row['payload_ratio'],3),
              'alloc',round(row['allocation_ratio'],3),'history_B,V',round(historical['bytes_ratio_median'],3),round(historical['verification_ratio_median'],3),
              'd1_B,V',round(d1['bytes_ratio_median'],3),round(d1['verification_ratio_median'],3))
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing summary')
    result = {'measurements_sha256':hashlib.sha256(args.measurements.read_bytes()).hexdigest(),
              'source_commit':meta['git_head'],'runs':expected,
              'frozen_binary_ternary_count_and_query_crosschecks':crosschecked,
              'frozen_measurements_sha256':hashlib.sha256(preserved_path.read_bytes()).hexdigest(),
              'comparison':'same prefix-size hash encoding, checkpoint wrappers, packed storage and detached verifier; binary flat MMB is the denominator; paired repetitions are descriptive, not a significance test',
              'summaries':summaries}
    args.output.write_text(json.dumps(result,indent=2)+'\n')


if __name__ == '__main__':
    main()
