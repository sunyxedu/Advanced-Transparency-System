"""Summarize exact accounting with both fast and coarsest wire baselines."""
import hashlib
import json
from pathlib import Path
import statistics

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent


def main():
    path=HERE/'accounting-2026-09-22.json'
    data=json.loads(path.read_text())
    for name,expected in data['metadata']['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest()==expected,name
    native=HERE.parent/'prefix_sizes/native/measurements-2026-09-22.json'
    assert hashlib.sha256(native.read_bytes()).hexdigest()==data['metadata']['measurements_sha256']
    assert len(data['runs'])==165
    keys={(r['n'],r['low_radix'],r['low_levels'],r['mode'],r['repetition']) for r in data['runs']}
    assert len(keys)==165
    controls={(r['n'],r['repetition']):r for r in data['runs'] if (r['low_radix'],r['low_levels'],r['mode'])==(2,0,'flat')}
    def coarse(q):
        return 8+48*q['mean_baseline_cut'] if q['query']=='consistency' else q['mean_canonical_bytes']
    groups={}
    for r in data['runs']:
        for i,q in enumerate(r['queries']):
            label=q.get('mode',str(q.get('delta')))
            base=controls[r['n'],r['repetition']]['queries'][i]
            assert label==base.get('mode',str(base.get('delta')))
            key=(r['n'],r['low_radix'],r['low_levels'],r['mode'],q['query'],label)
            groups.setdefault(key,[]).append((q,base))
    rows=[]
    for key,pairs in sorted(groups.items()):
        assert len(pairs)==3
        n,b,L,kind,query,label=key
        row={'n':n,'radix':b,'levels':L,'kind':kind,'query':query,'mode_or_delta':label,
             'canonical_bytes':statistics.mean(q['mean_canonical_bytes'] for q,_ in pairs),
             'same_scheme_coarsest_canonical_bytes':statistics.mean(coarse(q) for q,_ in pairs),
             'canonical_bytes_ratio_to_same_sized':statistics.median(q['mean_canonical_bytes']/q['mean_baseline_bytes'] for q,_ in pairs),
             'canonical_bytes_ratio_to_binary_same_planner':statistics.median(q['mean_canonical_bytes']/base['mean_canonical_bytes'] for q,base in pairs),
             'canonical_bytes_ratio_to_binary_coarsest':statistics.median(q['mean_canonical_bytes']/coarse(base) for q,base in pairs),
             'hash_blocks_ratio_to_binary_same_planner':statistics.median(q['mean_canonical_blocks']/base['mean_canonical_blocks'] for q,base in pairs),
             'mean_canonical_hash_blocks':statistics.mean(q['mean_canonical_blocks'] for q,_ in pairs),
             'mean_descriptor_nodes':statistics.mean(q['mean_nodes'] for q,_ in pairs),
             'mean_selection_steps':statistics.mean(q['mean_selection_steps'] for q,_ in pairs),
             'mean_extra_cut':statistics.mean(q['mean_extra_cut'] for q,_ in pairs),
             'queries_with_extra_cut':sum(q['queries_with_extra_cut'] for q,_ in pairs)}
        rows.append(row)
    all_queries=[q for r in data['runs'] for q in r['queries']]
    histories=[q for q in all_queries if q['query']=='consistency']
    out={'raw_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
         'scope':'wire/hash/descriptor counts only; coarsest canonical wire costs do not imply free shape computation',
         'source_commit':data['metadata']['git_head'],'queries':sum(q['samples'] for q in all_queries),
         'history_queries':sum(q['samples'] for q in histories),
         'history_queries_with_extra_cut':sum(q['queries_with_extra_cut'] for q in histories),
         'finite_max_extra_cut':max(q['max_extra_cut'] for q in histories),'summaries':rows}
    print(json.dumps(out,indent=2))


if __name__=='__main__':
    main()
