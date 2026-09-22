"""All boundary-decoder cases against both measured reference generators."""
import hashlib
import json
from pathlib import Path
import statistics

HERE=Path(__file__).resolve().parent
source=HERE/'measurements-2026-09-22.json'
data=json.loads(source.read_text())
assert len(data['runs'])==33 and data['metadata']['source_verified_after_run']
rows=[]
for radix,levels,mode in data['metadata']['schemes']:
    runs=[x for x in data['runs'] if (x['low_radix'],x['low_levels'],x['mode'])==(radix,levels,mode)]
    assert len(runs)==3 and all(x['previous_native_counts_and_roots_match'] for x in runs)
    for delta in (1,16,1024,500001):
        qs=[next(q for q in x['queries'] if q['delta']==delta) for x in runs]
        row={'radix':radix,'levels':levels,'mode':mode,'delta':delta,'n':1000003}
        for field in ['mean_logical_bytes','verification_ns_per_query']:
            ratios=[q['boundary'][field]/q[field] for q in qs]
            row[field]={'reference_mean':statistics.mean(q[field] for q in qs),
                        'boundary_mean':statistics.mean(q['boundary'][field] for q in qs),
                        'paired_ratio_median':statistics.median(ratios),'paired_ratio_min':min(ratios),'paired_ratio_max':max(ratios)}
        ratios=[q['boundary']['generation_ns_per_query']/q['best_reference_generation_ns_per_query'] for q in qs]
        row['generation_ns_per_query']={'original_mean':statistics.mean(q['original_generation_ns_per_query'] for q in qs),
                                      'fused_mean':statistics.mean(q['generation_ns_per_query'] for q in qs),
                                      'best_reference_mean':statistics.mean(q['best_reference_generation_ns_per_query'] for q in qs),
                                      'boundary_mean':statistics.mean(q['boundary']['generation_ns_per_query'] for q in qs),
                                      'paired_ratio_median':statistics.median(ratios),'paired_ratio_min':min(ratios),'paired_ratio_max':max(ratios)}
        row['fused_over_original_generation_ratio_median']=statistics.median(q['generation_ns_per_query']/q['original_generation_ns_per_query'] for q in qs)
        row['generation_plus_one_verification_ratio_median']=statistics.median((q['boundary']['generation_ns_per_query']+q['boundary']['verification_ns_per_query'])/(q['best_reference_generation_ns_per_query']+q['verification_ns_per_query']) for q in qs)
        for field in ['mean_cut','mean_closure_blocks','mean_closing_operations','mean_fused_summary_reads']:
            row[field]=statistics.mean(q[field] for q in qs)
        for field in ['mean_lca_queries','mean_meta_lca_queries','mean_range_selections','mean_selection_steps','mean_reductions','public_geometry_allocated_bytes','wire_decode_ns_per_query']:
            row[field]=statistics.mean(q['boundary'][field] for q in qs)
        # A reference wire accounting bound, not a measured packed parser.
        # With P derived from cut sizes, each of the two postorder streams
        # ends when P (or C) pushes have occurred and one stack item remains.
        # Hence no individual program lengths are needed. Binary opcodes use
        # one bit; mixed profiles use two. Only final-byte padding is extra.
        bits=1 if radix==2 else 2
        candidate=row['mean_logical_bytes']['boundary_mean']
        row['packed_explicit_same_cut_reference']={'opcode_bits':bits,'fixed_cut_bytes':candidate,
            'mean_byte_upper_bound':candidate+bits*row['mean_closing_operations']/8+1,
            'status':'Analytic wire upper bound with at most one byte padding; no native packed-parser timing.'}
        rows.append(row)
result={'measurements_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'summarizer_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'measured_git_head':data['metadata']['git_head'],'runs':33,'appends':sum(x['n'] for x in data['runs']),
        'matched_history_queries':sum(q['samples'] for x in data['runs'] for q in x['queries']),
        'timed_proof_generations':sum(q['samples']*6*3 for x in data['runs'] for q in x['queries']),
        'timed_proof_verifications':sum(q['samples']*6*8*2 for x in data['runs'] for q in x['queries']),
        'all_case_medians_have_slower_boundary_verification':all(x['verification_ns_per_query']['paired_ratio_median']>1 for x in rows),
        'all_case_medians_have_slower_generation_plus_one_verification':all(x['generation_plus_one_verification_ratio_median']>1 for x in rows),
        'decision':'Direct boundary decoding reduces the prior arena overhead but still fails this CPU performance gate. Fixed-size cuts save bytes only against the unpacked reference format; compact explicit opcodes further limit that wire advantage. This is not a SOTA result.',
        'scope':'N=1,000,003; three processes per topology; all six original/fused/boundary generation orders; balanced verifier order; eight verification repetitions per round. Results are descriptive medians of batch means, not tail latencies. Same archive, roots and hash joins. No disk, network, signatures or record payload storage.',
        'rows':rows}
(HERE/'summary-2026-09-22.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k not in ('rows','scope')},indent=2))
