"""Collect separately verified source commitments, ranked tariffs, key queries, live updates and retained-cover costs."""

from hashlib import sha256
import json
from pathlib import Path

from single_successor_source import ROOT


def load(path):return json.loads(path.read_bytes())


def main():
    result={}
    for case,folder in [('go','go144'),('sabre','sabre464'),('go','go49152')]:
        d=ROOT/folder
        geo=load(d/'geometry.json')
        fees=load(d/'incremental.json')
        upd=load(d/'root-only-updates.json')
        age=load(d/'ages.json')
        programs={}
        if folder!='go49152':
            for m in ('global','per-key','optimal'):
                x=d/m
                status=load(x/'cost.json')
                if (x/'verified.json').is_file():
                    installed=load(x/'verified.json');receipt=x/'receipt'
                    assert sha256(receipt.read_bytes()).hexdigest()==installed['receipt_sha256']
                    status.update(resolved_stock_receipt=installed['receipt_sha256'],stock_bytes=installed['receipt_bytes'],
                                  protected=load(x/'verified-sessions.json'))
                    if (x/'edges/checked.json').is_file():status['targeted_boundaries']=load(x/'edges/checked.json')
                else:status['direct_stock']='execution and genuine base-root rebracketing only'
                programs[m]=status
            old=load(d/'old-cuts/verified.json')
            assert len(old)==2*(fees['issuances']+1)
            install=load(d/'age-install.json')
            for mode in install.values():assert mode['cover_native_digest']==age['policies']['dyadic']['catalogue_root']
        else:programs=load(d/'conditional.json')['profiles'];install=None
        controls={k:dict(epochs=v['retained_epochs'],native_slots=v['full_perfect_digest_slots_independent'],
            max_age_excess=v['age']['max_excess_over_ceil_log_age_plus_one'],max_catalogue_excess=v['age']['max_combined_excess'],
            historical_positive_count=v['age']['historical_positive_queries'],sessions=v['sessions']) for k,v in age['policies'].items()}
        result[folder]=dict(source=programs,raw=fees['raw_records'],occ=fees['postings'],keys=fees['keys'],epochs=fees['issuances'],
                          global_rank_geometry=geo['global_ranks'],keyed_geometry=geo['keyed_complete']['maxima'],
                          native_plain_optimum=geo['plain_minimax'],publication_work=fees['totals'],incremental=upd['total'],
                          retained=controls,age_installation=install)
        if folder!='go49152':result[folder]['native_timings']=load(ROOT/'latency'/(case+'.json'))['results']
    (ROOT/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:(v['raw'],v['occ'],v['global_rank_geometry']['known_subtree_options']['optimized_all']['maximum'],
              v['native_plain_optimum']) for k,v in result.items()})


if __name__=='__main__': main()
