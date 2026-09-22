"""Describe all matched native history cases, including verifier regressions."""
import hashlib
import json
from pathlib import Path
import statistics

HERE=Path(__file__).resolve().parent
source=HERE/'measurements-2026-09-22.json'
data=json.loads(source.read_text())
assert data['metadata']['source_verified_after_run'] and len(data['runs'])==33
rows=[]
for radix,levels,mode in data['metadata']['schemes']:
    runs=[x for x in data['runs'] if (x['low_radix'],x['low_levels'],x['mode'])==(radix,levels,mode)]
    assert len(runs)==3 and all(x['previous_native_counts_and_roots_match'] for x in runs)
    for delta in [1,16,1024,1000003//2]:
        qs=[next(q for q in x['queries'] if q['delta']==delta) for x in runs]
        row={'radix':radix,'levels':levels,'mode':mode,'delta':delta,'n':1000003}
        for field in ['mean_logical_bytes','generation_ns_per_query','verification_ns_per_query']:
            ratios=[q['guided'][field]/q[field] for q in qs]
            row[field]={'generic_mean':statistics.mean(q[field] for q in qs),
                        'guided_mean':statistics.mean(q['guided'][field] for q in qs),
                        'paired_ratio_median':statistics.median(ratios),'paired_ratio_min':min(ratios),'paired_ratio_max':max(ratios)}
        totals=[(q['guided']['generation_ns_per_query']+q['guided']['verification_ns_per_query'])/(q['generation_ns_per_query']+q['verification_ns_per_query']) for q in qs]
        row['generation_plus_one_verification_ratio_median']=statistics.median(totals)
        for field in ['mean_cut','mean_closure_blocks','mean_generation_node_visits']:
            row[field]=statistics.mean(q[field] for q in qs)
        for field in ['mean_refinement_splits','mean_flag_bits','mean_metadata_nodes','mean_selection_steps','mean_arena_capacity_bytes','planning_ns_per_query','wire_decode_ns_per_query']:
            row[field]=statistics.mean(q['guided'][field] for q in qs)
        rows.append(row)
result={'measurements_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
        'summarizer_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'measured_git_head':data['metadata']['git_head'],'runs':len(data['runs']),
        'appends':sum(x['n'] for x in data['runs']),'matched_history_queries':sum(q['samples'] for x in data['runs'] for q in x['queries']),
        'paired_cases':len(rows),'all_case_medians_have_slower_guided_verification':all(x['verification_ns_per_query']['paired_ratio_median']>1 for x in rows),
        'decision':'This arena-based guided verifier fails the CPU performance gate. Smaller wire size and faster generation alone are not a SOTA result. The original explicit generator also admits an ordinary single-traversal improvement that has not yet been measured here.',
        'scope':'One source length, three process repetitions, four balanced-order timing rounds per query batch. Generic/guided share the same full persistent archive, roots and cuts. Both omit network, disk, signatures, availability, and record payload storage. This does not measure tails or reduced archive storage.',
        'rows':rows}
(HERE/'summary-2026-09-22.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k not in ('rows','scope')},indent=2))
