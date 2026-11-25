"""Join the independently checked operational reports without conflating root or source contracts."""

import json
from fractions import Fraction

from check_catalog_splice_source import OUT, ZIP
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def read(path):
    return json.loads(path.read_bytes())


def cohort(case):
    p = OUT/case
    lower = read(p/'mandatory-adjacencies.json')
    origin = read(p/'detached-source-audit.json')
    capped_source = read(p/'detached-single-audit.json')
    require((origin['raw'],origin['raw_root'],origin['approved_wasm']) ==
            (capped_source['raw'],capped_source['raw_root'],capped_source['approved_wasm']),
            'different inputs licensed two catalogue families')
    cpu = read(p/'matched-auditor-cpu.json')
    two = read(p/'two-stage-witnesses.json')
    widths = read(p/'matched-run-windows.json')
    held = read(p/'held-and-cold.json')
    base = read(p/'published-splice.json')
    require(base['occurrences'] == lower['rows'] == origin['normalized'] and base['raw'] == origin['raw']
            and base['issuances'] == origin['issued'] and base['nodes'] == base['audits']['joins'],
            'source calendars or unique coarsest nodes disagree')
    arcs = {}
    for name in ('published-splice','published-perfect','published-patricia','published-cartesian',
                 'published-avl','published-avl-runs','published-avl-batched','single-splice','single-cap2',
                 'single-cap4','single-patricia','single-avl-batched'):
        cost = read(p/(name+'.json'))
        require(cost['auxiliary_bytes'] == (p/(name+'.rows')).stat().st_size
                and cost['matched']['returned'] == base['matched']['returned']
                and cost['matched']['raw_body_bytes'] == base['matched']['raw_body_bytes']
                and cost['shared_input_files'] == base['shared_input_files'], 'mismatched physical layout or requests')
        if name.startswith('published-'):
            require(cost['nodes'] >= lower['different_adjacencies'], 'different boundary lower scope')
        a = dict(proper=cost['nodes'],layout_bytes=cost['auxiliary_bytes'],
                 directory_and_names=cost['auxiliary_bytes']+cost['shared_leaf_addressing'],
                 original_data_and_directory_bytes=cost['directory_with_source_bytes'],cut_bytes=cost['audits']['receipt_bytes'],
                 per_epoch_compressed_cut_bytes=cost['audits']['zstd_bytes'],true_connectors=cost['audits']['joins'])
        if name in cpu['modes']:
            a['matched_checker_cpu_seconds'] = cpu['modes'][name]['median_cpu']
        if name in widths:
            a['complete_cold_window_bytes'] = widths[name]['minimum']
        if name in held:
            a.update(complete_cold_window_bytes=held[name]['minimum'],held_head_payload_bytes=held[name]['held_minimum'])
            trust,stream = decode((p/(name+'.audit')).read_bytes())
            require(trust == decode((p/(name+'.trust')).read_bytes()),'different enrolled audit stream')
            a['signed_audit_transfer_bytes'] = sum(len(ZIP.compress(encode(row))) for row in stream)
        arcs[name] = a
    tradeoffs = {}
    for metric in ('complete_cold_window_bytes','held_head_payload_bytes'):
        peaks,one = arcs['published-splice'],arcs['single-cap2']
        extra_audit = one['signed_audit_transfer_bytes']-peaks['signed_audit_transfer_bytes']
        saved_query = peaks[metric]-one[metric]
        crossing = None if not saved_query else Fraction(extra_audit,saved_query)
        tradeoffs[metric] = dict(single_extra_audit_bytes=extra_audit,single_saved_query_cohort_bytes=saved_query,
                                 cohorts_per_complete_audit_crossing=None if crossing is None else str(crossing))
    cumulative = None
    if (p/'cumulative-native.json').exists():
        d = read(p/'cumulative-native.json')
        require(all(d['matched'][k] == base['matched'][k] for k in ('queries','returned','raw_body_bytes','raw_side_bytes')),
                'rows differ in the genuine cumulative map comparison')
        cumulative = dict(directory_and_postings=d['ordinary_witness_files_with_postings'],
                          complete_cold_window_bytes=d['matched']['complete_zstd_bytes'],held_head_payload_bytes=d['matched']['held_minimum'])
    return dict(raw=origin['raw'],external_signed_size=origin['external_signed_size'],occurrences=lower['rows'],
                keys=lower['keys'],epochs=origin['issued'],forced_adjacencies=lower['different_adjacencies'],
                issued_peak_catalogues=lower['catalogues'],raw_bytes=base['shared_input_files'],
                returned=base['matched']['returned'],questions=base['matched']['queries'],
                time_samples=len(cpu['epochs']),time_sample_new_rows=cpu['records'],time_rounds=cpu['repetitions'],
                actual_layouts=arcs,prior_cumulative=cumulative,publication_query_tradeoffs=tradeoffs,
                two_stage_official_peak_triples=two['tested'],
                two_stage_splits={k:v['splits'] for k,v in two['arms'].items()},
                two_stage_joint_cut_bytes=sum(v['common_three_source_zstd'] for v in two['examples']))


if __name__ == '__main__':
    rows = {k:cohort(k) for k in ('go144','sabre464','sabre','go49152','argon','go')}
    save_report(OUT/'summary.json',rows)
    print(sum(x['questions'] for x in rows.values()),'matched questions;',sum(x['epochs'] for x in rows.values()),
          'real-calendar issuances across the six source prefixes')
