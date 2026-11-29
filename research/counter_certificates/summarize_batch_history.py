"""Export the matched source, archive and original-proof score evidence and comparison figures."""

from pathlib import Path
from fractions import Fraction
import json
import sys

try:
    import matplotlib
except ImportError:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tmp/ordered-catalog-splice-2026-11-25/.plot-packages"))
    import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

from check_matched_vindex_pages import save_report
from compare_backward_workload import NAMES


OUT=Path('tmp/batch-history-summary-2026-11-25')
TMP=Path('tmp')
CASES=('sabre','argon','go49152','go')
LABELS=('Sabre 8,192','Argon 24,576','Go 49,152','Go 262,144')


def read(path):return json.loads(path.read_bytes())


def matched_grain(folder):
    fixed = folder/'matched-fixed'
    plan = read(fixed/'plan.json')
    tuned = read(fixed/'tuned-grains/all-refined-best.json')
    bound = read(fixed/'transported-bounds.json')
    refitted = fixed/'refitted-bounds.json'
    if refitted.is_file():
        bound['refitted'] = read(refitted)
    physical = read(fixed/'verified.json')
    selectable = read(folder/'bytes/plan.json')
    panels, tuned_panels = [], []
    for suffix in ('', '-panel2'):
        trial = read(folder/('paired-matched-grain'+suffix+'.json'))
        prior = read(folder/('paired-byte-current'+suffix+'.json'))
        if (trial['proof_sha256'] != prior['proof_sha256'] or trial['inventory'] != prior['inventory']
                or trial['physical_bytes']['matched fixed grain'] != plan['physical_bytes']
                or trial['physical_bytes']['full byte ceiling'] != selectable['physical_bytes']):
            raise ValueError('matched physical size or native service evidence differs')
        panels.append(trial)
        finalist = read(folder/('paired-all-refined-grains'+suffix+'.json'))
        if (finalist['proof_sha256'] != trial['proof_sha256'] or finalist['inventory'] != trial['inventory']
                or finalist['physical_bytes']['tuned regular grain'] != tuned['physical_bytes']
                or finalist['physical_bytes']['full byte ceiling'] != selectable['physical_bytes']):
            raise ValueError('tuned physical size or original service evidence differs')
        tuned_panels.append(finalist)
    certified = bound.get('refitted', bound)['fixed_lower']
    if (Fraction(certified['native_words']['exact']) > Fraction(plan['upper'])
            or not max(plan['physical_bytes'],selectable['physical_bytes']) <= plan['ceiling'] == bound['budget']['ceiling']):
        raise ValueError('inconsistent fixed-grain placement or lower bound')
    return dict(plan=plan, physical=physical, bounds=bound, panels=panels,
                tuned=tuned, tuned_panels=tuned_panels)


def exception_panels(folder, prefix, winner, regular):
    panels = []
    stock = 'stock regular grain'
    matched = 'regular with empty exception kernel'
    augmented = 'regular with exceptions'
    expected_sizes = {
        stock: regular['physical_bytes'],
        matched: regular['physical_bytes'],
        augmented: winner['physical_bytes'],
    }
    for suffix in ('', '-panel2'):
        trial = read(folder / f'{prefix}{suffix}.json')
        reference = read(folder / f'paired-all-refined-grains{suffix}.json')
        if (trial['proof_sha256'] != reference['proof_sha256']
                or trial['inventory'] != reference['inventory']
                or trial['physical_bytes'] != expected_sizes):
            raise ValueError('different service bytes or native packet for regular/sparse control')
        candidate = trial['trials'][augmented]
        trial['faster_paired_rounds'] = {
            name: sum(
                run['total_cpu'] < control['total_cpu']
                for run, control in zip(candidate, trial['trials'][name], strict=True)
            )
            for name in (stock, matched)
        }
        panels.append(trial)
    return panels


def sparse_exceptions(folder):
    area = folder / 'regular-exceptions'
    winner = read(area / 'verified-best.json')
    regular = read(folder / 'matched-fixed/tuned-grains/all-refined-best.json')
    lean = read(area / 'space-tradeoff/verified.json')
    half = read(area / 'space-tradeoff/half-gain.json')
    regular_work = Fraction(regular['upper'])
    if (Fraction(winner['baseline_upper']) != regular_work or winner['physical_bytes'] > regular['ceiling']
            or Fraction(winner['upper']) >= regular_work):
        raise ValueError('regular and augmented layouts differ from the fitted comparison')
    for smaller in (lean, half):
        if smaller['physical_bytes'] >= regular['physical_bytes'] or Fraction(smaller['upper']) >= regular_work:
            raise ValueError('historical archive must reduce both physical bytes and expected SHA work')
    for placement in (winner, lean, half):
        for label, check in placement['verified'].items():
            original = regular['verified'][label]
            if check['proof_sha256'] != original['proof_sha256'] or check['baseline_hashes'] != original['hashes']:
                raise ValueError('different original workload for regular and sparse postings')
    return dict(
        placement=winner,
        panels=exception_panels(folder, 'paired-regular-exceptions', winner, regular),
        routed_panels=exception_panels(folder, 'paired-routed-exceptions', winner, regular),
        smaller=lean,
        half_gain=half,
        smaller_panels=exception_panels(folder, 'paired-space-tradeoff', lean, regular),
        half_gain_panels=exception_panels(folder, 'paired-half-gain', half, regular),
    )


def data():
    all_data={}
    for case in CASES:
        name=NAMES[case];q=TMP/'batch-spine-service-2026-11-25'/case/'direct'
        arc=TMP/'batch-spine-store-2026-11-25'/name
        g=TMP/'batch-spine-matched-native-2026-11-25'/name
        rows=read(q/'issue.json')['questions'];active=[v for v in rows if v['kind']!='empty']
        newer=read(q/'audit.json');existing=read(TMP/'backward-radix-updates-2026-11-25'/case/'audit.json')['medians']
        cache=read(g/'repair8-paired.json')
        discounted=read(g/'discount.json')
        discounted['paired']=read(g/'repair8-discount-paired.json')
        marg=TMP/'native-cache-marginals-2026-11-25'/case
        cost=read(marg/'results.json');pop=read(marg/'population.json')
        native=read(TMP/'batch-spine-native-2026-11-25'/case/'matched.json')
        original=TMP/'native-complete-block-price-2026-11-25'/case
        integrated=TMP/'combined-original-archive-2026-11-25'/name
        hard=read(original/'hard-quota-guard-0'/'certificate.json')
        guarded=read(original/'all-words-guard-2'/'certificate.json')
        if not hard['attained'] or not guarded['attained']:
            raise ValueError(f"unresolved claimed optimum on {case}")
        optional=original/'all-words-guard-0'/'certificate.json'
        raw=dict(aligned=hard,all_after_guard=guarded,
                 unrestricted=read(optional) if optional.exists() else None,
                 causal=read(original/'causal-competition'/'result.json'),
                 same_price=read(original/'mixed-calls'/'result.json'))
        all_bounds=original/'unrestricted-bounds'
        feasible=read(all_bounds/'exchanged'/'result.json')
        dual=max((row for row in (read(f) for f in all_bounds.glob('price-split-*.json')) if row.get('witness')),
                 key=lambda row:Fraction(row['lower']))
        upper=Fraction(int(feasible['native_cost']),int(feasible['scale']))
        lower=Fraction(dual['lower'])/int(feasible['scale'])
        if lower>upper:raise ValueError(f"global raw storage certificates disagree on {case}")
        raw['unrestricted_bounds']=dict(quota=feasible['budget'],expected=float(upper),lower=float(lower),
            relative_gap=float(upper/lower-1),exact=lower==upper,witness=dual['witness'],witness_bytes=dual['witness_bytes'],
            swaps=len(feasible['swaps']),fringe_words=feasible['layout']['fringe_words'],whole_file=feasible['layout'])
        raw['shared_floor']=read(original/'shared-floor'/'certificate.json')
        map_local={}
        for policy in ('discount','full'):
            locality=g/('batched-exchange-'+policy)
            record=read(locality/'result.json')
            map_local[policy]=dict(quota=record['quota'],previous=record['previous_expected'],expected=record['expected'],
                exchanges=len(record['swaps']),passes=len(record['passes']),selection_cpu=record['cpu_s'])
            checks=[(q.name,read(q)) for q in locality.glob('primary-*.json')]
            if checks:
                path,report=max(checks,key=lambda v:Fraction(v[1]['lower']))
                map_local[policy].update(certified_lower=report['lower_expected'],witness=path.replace('.json','.gz'))
        sq={}
        for mode in ('signed','bare'):
            f=TMP/'batch-spine-merklesquare-2026-11-25'/case/mode/'report.json'
            if f.exists():
                a=read(f)
                sq[mode]=dict(terminal_mixed=a['trials'][-2]['complete'],
                              new_smaller=sum(y['complete_bytes']<x['complete'] for x,y in zip(a['trials'],rows) if y['kind']!='empty'),
                              original_occurrences=a['native']['Rows'],tracked_owners=a['native']['Owners'],
                              first_or_followup_audits=a['native']['Roles']['auditor adjacent extension'],
                              distinct_old_pins=read(f.parent/'provenance.json')['pinned_distinct_epochs'] if (f.parent/'provenance.json').exists() else None)
        curve={}
        for opt in ('relation','repair8','repair32','repair128'):
            b=read(arc/(opt+'-build.json'));c=read(arc/(opt+'-cold.json'))
            old=read(g/'k1-unit.json')['budgets'][opt]
            curve[opt]=dict(bytes=sum(b['physical'].values()),native=sum(v['cpu_s'] for v in c['reads']),
                          locator_bytes=b['clock']['file_bytes'],retained=b['repair']['retained'] if b.get('repair') else b['branches']+b['spines'],
                          mpt=old,windows=c['verified_windows'],raw_returns=c['raw_bodies'])
        all_data[case]=dict(epochs=newer['roots'],update_bytes=newer['update_bytes'],existing_updates=existing,
                     complete_windows=len(rows),nontrivial=len(active),terminal_mixed=rows[-2],
                     wins={m:sum(x['complete_bytes']<x['stock'][m] for x in active) for m in ('vi','rd','hyp','fq','avl')},
                     physical=curve,selected_original=cache,discounted_original=discounted,official_square=sq,point_cpu=native['medians'],point_files=native['physical'],
                     all_scores=cost['results'],widths=pop['results'],raw_duplicate_leaves=cost['duplicate_original_leaf_occurrences'],
                     publication=read(TMP/'batch-spine-sweep-2026-11-25'/case/'report.json')['medians'],
                     raw_quota=raw,complete_archive=read(integrated/'all-plans.json'),
                     certified_archive=read(integrated/'certified.json') if (integrated/'certified.json').exists() else None,
                     map_exchange=map_local,exchanged_service=read(integrated/'batch-exchanged.json'))
        coupled=TMP/'joint-unrestricted-native-history-2026-11-25'/name
        windows=TMP/'all-registered-key-windows-2026-11-25'/name
        selectable=TMP/'selectable-native-postings-2026-11-29'/name
        compiler=TMP/'issued-window-compiler-2026-11-29'
        split=TMP/'splitmt-native-history-2026-11-29'/name
        fixed_dual=read(windows/'replayed.json')
        full_dual=read(selectable/'reduced/replayed.json')
        if Fraction(fixed_dual['lower'])>Fraction(fixed_dual['upper']) or Fraction(full_dual['lower'])>Fraction(full_dual['upper']):
            raise ValueError('inconsistent restored original-storage optimum interval')
        literal=TMP/'all-key-sweep-audit-2026-11-29'
        fixed_literals=read(literal/(case+'-literal-wire.json'))
        selected_literals=read(literal/(case+'-literal-selectable.json'))
        if (fixed_literals['proof_sha256'] != selected_literals['proof_sha256']
                or fixed_literals['producer_hashes'] != selected_literals['placements']['fixed']['producer_hashes']):
            raise ValueError(f'original literal packet or primitive hash count differs on {case}')
        all_data[case].update(coupled_roles=read(coupled/'bound.json'),
            population=dict(plan=read(windows/'plan.json'),bound=read(windows/'bound.json'),
                            replayed_bound=fixed_dual,
                            physical=read(windows/'verified-windows.json'),whole_dates=read(windows/'enumeration.json'),
                            posting_check=read(windows/'posting-check.json'), service=read(windows/'paired-service.json')),
            selectable=dict(budgets={mode:dict(plan=read(selectable/mode/'plan.json'),
                                               physical=read(selectable/mode/'verified.json'))
                                     for mode in ('reduced','large','guarded','bytes')},bound=read(selectable/'reduced/bound.json'),
                            replayed_bound=full_dual,
                            service=read(selectable/'paired-guarded.json'),byte_service=read(selectable/'paired-byte-current.json'),
                            second_panel=read(selectable/'paired-byte-current-panel2.json'),
                            matched_grain=matched_grain(selectable),
                            regular_exceptions=sparse_exceptions(selectable),
                            posting_compiler=read(selectable/'post-compiler.json'),grid=read(selectable/'post-compiler-grid.json')),
            compiler=dict(arbitrary=read(compiler/(name+'-arbitrary.json')),monotone=read(compiler/(name+'-monotone-three.json'))),
            literal=dict(fixed=fixed_literals,selectable=selected_literals),
            boundaries=read(split.parent/(case+'-boundary.json')),
            explicit_windows=read(TMP/'explicit-native-frontiers-2026-11-29'/(case+'-signed.json')),
            splitmt=read(split/'comparison-bytes.json'))
    return all_data


def figures(d):
    plt.rcParams.update({'font.size':9,'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42})
    colors=['#617486','#b65c31','#226960','#58a18d']
    fig,axs=plt.subplots(1,2,figsize=(8.8,3.35))
    x=np.arange(4);width=.24
    for i,(mode,label) in enumerate([('k1-unit-largest','Largest subtree'),('k1-unit-first','Initial gain'),('k1-unit','Recomputed gain')]):
        p=[d[c]['selected_original']['medians'][mode] for c in CASES]
        axs[0].bar(x+(i-1)*width,[r['cpu_s'] for r in p],width,color=colors[i],label=label)
        axs[1].bar(x+(i-1)*width,[r['native_total_map_hashes'] for r in p],width,color=colors[i])
    for ax in axs:
        ax.set_xticks(x,['Sabre\n8k','Argon\n24k','Go\n49k','Go\n262k'])
        ax.grid(axis='y',alpha=.19);ax.set_axisbelow(True)
    axs[0].set_ylabel('CPU seconds for 28 complete batches');axs[1].set_ylabel('Fresh native map hashes');axs[1].set_yscale('log')
    fig.legend(loc='upper center',ncol=3,frameon=False);fig.subplots_adjust(top=.83,left=.08,right=.98,bottom=.18,wspace=.28)
    fig.savefig(OUT/'matched-nodes.pdf');fig.savefig(OUT/'matched-nodes.png',dpi=150);plt.close(fig)
    fig,axs=plt.subplots(2,2,figsize=(8.8,5.0));handles=None
    for ax,case,title in zip(axs.flat,CASES,LABELS):
        items=list(d[case]['physical'].values())
        pa=ax.plot([v['bytes']/1e6 for v in items],[v['native'] for v in items],'o-',lw=1.4,ms=4,color=colors[1],label='Batch change trie')
        pb=ax.plot([v['mpt']['store_bytes']/1e6 for v in items],[v['mpt']['workload_cpu_s'] for v in items],'s-',lw=1.4,ms=4,color=colors[2],label='Original Patricia, marginal cache')
        handles=pa+pb;ax.set_title(title);ax.grid(alpha=.18);ax.set_xlabel('Complete archive (MB)');ax.set_ylabel('CPU seconds / 28 batches')
        ax.ticklabel_format(useOffset=False,axis='x')
    fig.tight_layout(rect=[0,0,1,.92],pad=1.0)
    fig.legend(handles=handles,loc='upper center',ncol=2,frameon=False)
    fig.savefig(OUT/'full-archives.pdf');fig.savefig(OUT/'full-archives.png',dpi=150);plt.close(fig)
    fig,axes=plt.subplots(1,2,figsize=(8.8,3.65))
    keys=('Sabre\n8k','Argon\n24k','Go\n49k','Go\n262k')
    for i,(mode,field,title) in enumerate((('causal','prior_cost','Online levels'),
                                          ('aligned','expected_fresh','Optimal aligned'),
                                          ('all_after_guard','expected_fresh','Optimal with floor'))):
        ys=[d[c]['raw_quota'][mode][field] for c in CASES]
        axes[0].bar(x+(i-1)*width,ys,width,color=colors[i],label=title)
    for i,(mode,title) in enumerate((('first-causal','Initial gain + levels'),('greedy-causal','Recomputed gain + levels'),
                                     ('joint-mean','Shared storage price'))):
        ys=[d[c]['complete_archive']['median_cpu_s'][mode]['total'] for c in CASES]
        axes[1].bar(x+(i-1)*width,ys,width,color=colors[i],label=title)
    for ax in axes:
        ax.set_xticks(x,keys);ax.grid(axis='y',alpha=.19);ax.set_axisbelow(True)
        ax.legend(loc='upper center',bbox_to_anchor=(.5,1.28),ncol=1,fontsize=8,frameon=False)
    axes[0].set_ylabel('Expected fresh RFC hashes per query')
    axes[1].set_ylabel('CPU seconds for complete mixed workload')
    fig.subplots_adjust(top=.76,left=.08,right=.98,bottom=.15,wspace=.29)
    fig.savefig(OUT/'native-historical-quota.pdf');fig.savefig(OUT/'native-historical-quota.png',dpi=160);plt.close(fig)
    fig,axes=plt.subplots(1,2,figsize=(9.1,3.15))
    for j,(method,label) in enumerate((('range tree','Range tree'),('endpoint sweeps','Endpoint sweeps'))):
        values=[d[c]['compiler']['arbitrary']['median_cpu_s'][method] for c in CASES]
        axes[0].bar(x+(j-.5)*.35,values,.34,label=label,color=colors[j])
    for j,(method,label) in enumerate((('tuned regular grain','Tuned regular posting grain'),
                                        ('full byte ceiling','Selectable posting hashes'))):
        values=[d[c]['selectable']['matched_grain']['tuned_panels'][1]['median_cpu_s'][method]['total'] for c in CASES]
        axes[1].bar(x+(j-.5)*.35,values,.34,label=label,color=colors[j])
    for ax in axes:
        ax.set_xticks(x,keys);ax.set_axisbelow(True);ax.grid(axis='y',alpha=.22)
        ax.legend(loc='upper center',bbox_to_anchor=(.5,1.35),frameon=False,fontsize=8)
    axes[0].set_ylabel('CPU seconds to compile arbitrary windows')
    axes[1].set_ylabel('CPU seconds to generate the same proofs')
    fig.subplots_adjust(top=.72,left=.08,right=.98,bottom=.15,wspace=.28)
    fig.savefig(OUT/'whole-window-service.pdf');fig.savefig(OUT/'whole-window-service.png',dpi=165);plt.close(fig)


if __name__=='__main__':
    OUT.mkdir(exist_ok=True,parents=True)
    result=data()
    save_report(OUT/'evidence.json',result)
    figures(result)
    print([(c,result[c]['epochs'],result[c]['update_bytes'],result[c]['terminal_mixed']['complete_bytes']) for c in CASES])
