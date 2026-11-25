"""Export the matched source, archive and original-proof score evidence and comparison figures."""

from pathlib import Path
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
                     publication=read(TMP/'batch-spine-sweep-2026-11-25'/case/'report.json')['medians'])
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


if __name__=='__main__':
    OUT.mkdir(exist_ok=True,parents=True)
    result=data()
    save_report(OUT/'evidence.json',result)
    figures(result)
    print([(c,result[c]['epochs'],result[c]['update_bytes'],result[c]['terminal_mixed']['complete_bytes']) for c in CASES])
