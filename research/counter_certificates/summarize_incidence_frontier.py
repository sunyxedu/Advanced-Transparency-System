"""Join the independently verified original-input, same-cache, source-seal and multi-query ledgers."""

from hashlib import sha256
import json
from pathlib import Path

from bench_incidence_directory import OUT
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode
from packed_digit_runs import require


ROOT = Path('tmp')
AVL = ROOT/'grouped-incidence-avl-2026-11-25'/'neighbors'
MULTI = ROOT/'multikey-incidence-2026-11-25'
SEAL = ROOT/'frequency-bank-source-2026-11-25'/'sabre464'
MMB = ROOT/'entropy-ready-catalog-2026-11-25'
CASES = ('go144','sabre464','go49152','sabre','argon','go')


def load(path):
    return json.loads(path.read_bytes())


def resources(cost):
    v = cost['serving']
    return dict(bytes=cost['file_bytes'],leaves=v['lookup_raw_leaf_reads'],joins=v['fresh_posting_joins'],
                peak=v['peak_fresh_posting_joins'])


def row(case):
    folder = OUT/case
    batches = load(folder/'report.json')
    raw = batches['original_raw']
    shape = batches['distribution']
    k = shape['incidences']
    pure = load(folder/'compact.json')
    ordered = load(AVL/case/'report.json')
    ordered_queries = load(AVL/case/'frontier.json')
    required_hash = pure['frequency']['answers']
    require(required_hash == pure['fixed']['answers'] == ordered_queries['answers_sha256'],'unmatched cumulative outputs')
    caps = load(folder/'cache.json')
    master = load(folder/'adaptive-1-cache.json')
    choice = load(folder/'adaptive-1.json')
    ordered_cache = load(AVL/case/'standalone.json')
    pins = decode((folder/'frequency.pins').read_bytes())
    require(shape['epochs'] == len(pins) and pins[-1][2] == k == ordered['final_incidence'] and
            pins[-1][1] == ordered['final_occurrences'] and pins[-1][3] == ordered['final_keys'],
            'different final projected scope')
    candidates = {**{mode:[resources(v) for k,v in caps[mode].items() if k=='8' or k.startswith('8+')] for mode in ('fixed','frequency')},
                  'adaptive-1':[resources(master[x]) for x in master if x=='8' or x.startswith('8-')],
                  'avl':[resources(ordered_cache[x]['ordered']) for x in ordered_cache if x == '8' or x.startswith('8+')]}
    baseline = resources(caps['frequency']['8'])
    within = {m:min((c for c in options if all(c[k] <= baseline[k] for k in ('leaves','joins','peak'))),
                    key=lambda c:c['bytes'],default=None) for m,options in candidates.items()}
    answers = {m:r['totals']['complete_held_bytes'] for m,r in pure.items()}
    answers.update(avl=ordered_queries['conditioned_queries']['complete_held_bytes'])
    answers['adaptive-1'] = choice['held_windows']['held_complete_bytes']
    updates = {m:r['totals']['compressed_witness'] for m,r in batches['arms'].items()}
    updates.update(avl=ordered['totals']['compressed_witness'])
    updates['adaptive-1'] = choice['totals']['compressed_witness']
    out = dict(raw=raw,occurrences=pins[-1][1],**shape,held_single_bytes=answers,cold_update_bytes=updates,
               query_count=pure['frequency']['totals']['queries'],range_outputs=pure['frequency']['totals']['returned'],
               reference_posting_work=baseline,qualified_threshold8_bytes=within,threshold8_options=candidates,
               common_raw_bytes=sum(ordered_cache['8']['ordered']['common_raw_files'].values()),answers=required_hash,
               permanently_promoted=choice['migrated_keys'])
    if (folder/'vindex.json').exists():
        v = load(folder/'vindex.json')
        require(v['body_commitments']==required_hash,'original VIndex opened different bodies')
        out['held_single_bytes']['vindex'] = v['held_transport']['held_complete_bytes']
        out['vindex_archive_original_budget'] = v['ordinary_witness_files_with_postings']
    if (folder/'writer-times.json').exists():
        out['paired_cpu'] = load(folder/'writer-times.json')['medians']
    if (MULTI/case/'vindex.json').exists():
        multi,vi = load(MULTI/case/'report.json'),load(MULTI/case/'vindex.json')
        grouped = {}
        for kind,q in multi['panels'].items():
            if kind not in vi:
                continue
            v = vi[kind]
            require(v['answer_sha256'] == q['original_answers_sha256'] and
                    all(q[m]['prices']['joint']['answer_sha256'] == v['answer_sha256'] for m in ('frequency','fixed','ordered')) and
                    v['same_deduplicated_bodies'] == q['distinct_original_bodies'] and
                    v['original_raw_rfc_bytes'] == q['raw_RFC_proof_bytes'],'different joint raw obligations')
            rates = {m:q[m]['prices']['joint']['bytes'] for m in ('frequency','fixed','ordered')}
            rates['vindex'] = v['arms']['VIunion1']['bytes']
            grouped[kind] = dict(queries=q['queries'],names=q['distinct'],outputs=q['hits'],unique_originals=q['distinct_original_bodies'],
                                 same_raw_hash=q['original_answers_sha256'],held_complete_bytes=rates)
        out['multi'] = grouped
    return out


def main():
    data = {case:row(case) for case in CASES}
    require(sum(s['epochs'] for s in data.values())==1316 and sum(s['query_count'] for s in data.values())==768,
            'missing authentic issuance or historical query')
    complete = load(SEAL/'crossover'/'complete.json')
    for q,r in complete.items():
        path=SEAL/'crossover'/q/(r['chosen']+'.wire')
        require(path.stat().st_size == r['complete_bytes'] and
                sha256(path.read_bytes()).hexdigest() == r['checked_transports'][r['chosen']]['wire_sha256'],
                'saved genuine complete response mismatch')
    belts = {}
    for case in ('go','go49152','sabre','argon'):
        f,d=load(MMB/(case+'-f-mmb.json')),load(MMB/'double'/(case+'.json'))
        old=(MMB/'double'/(case+'-stock.roots')).read_bytes()
        require(old == (MMB/'double'/(case+'-early.roots')).read_bytes() and len(old)==32*d['rows'],
                'modified original double-bagged root')
        belts[case]=dict(raw=d['rows'],forward_peak=f['worst_count_and_last_position'],
                         forward_before=f['ordinary_total'],forward_after=f['tight_total'],
                         double_before=d['original_stock'],double_after=d['early'])
    step = ROOT/'frequency-bank-step-2026-11-25'
    earlier = step/'sabre16-56'
    step_history = load(earlier/'historical.json')
    require(step_history['receipt_sha256']==sha256((earlier/'receipt').read_bytes()).hexdigest() and
            (earlier/'expected').stat().st_size == 340 and
            (step/'sabre16-128'/'expected').read_bytes() == (step/'sabre56-128'/'expected').read_bytes(),
            'different continued history or actual receipt')
    score = dict(cases=data,sealed_cold_responses=complete,receipt_cost=load(SEAL/'proof.json'),
                 direct_carry_cache=load(ROOT/'registered-incidence-2026-11-25/sabre464/frequency/report.json')['first'],
                 original_merkle_belts=belts,synthetic=load(OUT/'synthetic-information.json'),
                 continued_16_to_56=dict(proof=load(earlier/'proof.json'),historical=step_history),
                 continued_56_to_128_execution=load(step/'sabre56-128'/'execution.json'),
                 local_quorums={suite:load(ROOT/'pq-incidence-quorum-2026-11-25/sabre464'/(suite+'-adaptive-1')/'crossover.json')
                                for suite in ('Ed25519','ML-DSA-44')})
    save_report(OUT/'frontier.json',score)
    print('checked',len(data),'original workloads,',len(complete),'cold decision points,',len(belts),'equal-root workloads')


if __name__ == '__main__':
    main()
