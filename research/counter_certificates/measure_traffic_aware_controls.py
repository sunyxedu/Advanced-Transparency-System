"""Price existing directory encodings with the same input heads, counting both repeated and cached hashing."""

import argparse
from hashlib import sha256
import json
from random import Random
from statistics import median
from types import SimpleNamespace

from cochange_archive_storage import directory,locator
from cochange_merkle_map import EMPTY,Ref,Session
from cochange_recent_control import apply
from measure_traffic_aware_merkle import EXISTING,OUT,inputs
from ownerless_cochange import Locator
from sampled_cohort_index import update
from traffic_aware_archive import MemoSession


def audit(frames,method,probability,seed,training=0):
    from measure_cohort_original_layout import update_bucket
    coin=Random(seed);store={};cache={};birth=top=EMPTY;states=[];locations={};loc=Locator({},0)
    calls=0;moved=0;expected={};frozen=0;coverage=set();have_split=False
    for epoch,rows in enumerate(frames,1):
        sess=MemoSession(store,cache)
        if method=='flat':
            top=update_bucket(sess,top,rows) if rows else top
        elif method=='keep':
            birth,top,changed=apply(sess,birth,top,rows,[locations.get(k) for k,_,_ in rows],epoch,keep_complete=True)
            locations.update(changed);moved+=len(changed)
        else:
            if method=='sampled':split=int(coin.random()<probability)
            elif method=='freeze-prefix':split=int(epoch<=training)
            elif method=='freeze-cover':split=int(not frozen)
            else:split=int(method=='exact')
            birth,top,changes,info=update(sess,birth,top,rows,[loc.current.get(k) for k,_,_ in rows],split)
            loc.update(epoch,changes);moved+=len(changes)
            if method=='freeze-cover' and not frozen:
                have_split|=bool(info['splits'])
                if info['splits'] or info['births']:coverage.clear()
                else:coverage.update(k for k,old,_ in rows if old is not None)
                if have_split and len(coverage)==len(loc.current):frozen=epoch
        states.append(top if method=='flat' else SimpleNamespace(births=birth,groups=top))
        calls+=sess.creations;expected.update((k,head) for k,_,head in rows)
    original=directory(states,store,grouped=method!='flat')
    start=EMPTY if method=='flat' else SimpleNamespace(births=EMPTY,groups=EMPTY)
    with_genesis=directory([start,*states],store,grouped=method!='flat')
    s=Session(store=store)
    for k,h in expected.items():
        if method=='flat':v=s.find(top,k)
        else:
            group=locations[k] if method=='keep' else loc.current[k]
            ptr=Ref.read(s.find(top,group));v=s.find(ptr,k)
        assert v==h
    assert len(store)==len(cache)
    return dict(method=method,seed=seed,attempted_hashes=calls,cached_sha_calls=len(cache),
                uncached_sha_blocks=3*calls,cached_sha_blocks=3*len(cache),transient_terms=len(cache)-original['unique_hash_words'],
                archive_bytes=original['bytes'],including_genesis=with_genesis['bytes'],archive_sha256=original['sha256'],
                moves=moved,frozen_after=frozen or (training if method=='freeze-prefix' else None),
                locator=(locator(loc,len(frames)) if method not in ('flat','keep') else None))


def main(case):
    frames,_,metadata=inputs(case);root=OUT/case;root.mkdir(exist_ok=True,parents=True)
    published=json.loads((EXISTING/('noisy-small/noisy-layout.json' if case=='noisy' else 'original-layout.json')).read_text())
    rows={}
    for label in ('flat','keep','exact','sampled','freeze-prefix','freeze-cover'):
        if label=='sampled':
            seeds=range(9 if case=='noisy' else 3)
        else:seeds=(0,)
        variants=[]
        for seed in seeds:
            d=audit(frames,label,.2 if case=='noisy' else .125,seed,metadata['training_early'])
            if label.startswith('freeze'):pass
            elif case=='noisy':
                target=published['results'][label]['runs'][seed]
                assert target['total']==d['attempted_hashes'] and target['bytes']==d['archive_bytes']
            elif label=='sampled':
                target=published['sampled_one_eighth'][str(seed)]
                assert target['created']==d['attempted_hashes'] and target['packed']['sha256']==d['archive_sha256']
            else:
                before={'flat':'flat','keep':'last-update-keep-whole','exact':'learned'}[label]
                assert published['ordinary_joins'][before]==d['attempted_hashes']
            variants.append(d)
        rows[label]=variants
        print(case,label,[(x['attempted_hashes'],x['cached_sha_calls'],x['archive_bytes']) for x in variants],flush=True)
    (root/'matched-reference.json').write_text(json.dumps(rows,indent=2)+'\n')


def summary(case):
    area=OUT/case;birth=json.loads((area/'births.json').read_text())
    assert (area/'births.bin').stat().st_size==birth['bytes']
    assert sha256((area/'births.bin').read_bytes()).hexdigest()==birth['sha256']
    references=json.loads((area/'matched-reference.json').read_text());baselines={}
    for method,runs in references.items():
        baselines[method]=dict(attempted=median(r['attempted_hashes'] for r in runs),
            uncached_blocks=median(r['uncached_sha_blocks'] for r in runs),
            memoized=median(r['cached_sha_calls'] for r in runs),memoized_blocks=median(r['cached_sha_blocks'] for r in runs),
            directory_bytes=median(r['including_genesis'] for r in runs),
            with_locator=(median(r['including_genesis']+(r['locator']['bytes'] if r.get('locator') else 0) for r in runs)
                          if method!='keep' else None),transient_memo_terms=median(r['transient_terms'] for r in runs))
    traffic={}
    for path in sorted(area.glob('*/results.json')):
        d=json.loads(path.read_text());directory=(path.parent/'directory').read_bytes();book=(path.parent/'locator').read_bytes()
        assert (len(directory),sha256(directory).hexdigest())==(d['directory_bytes'],d['directory_sha256'])
        assert (len(book),sha256(book).hexdigest())==(d['locator_bytes'],d['locator_sha256'])
        calls=d['leaf_requests']+d['join_requests'];cached=d['actual_leaf_hashes']+d['actual_branch_hashes']
        physical=cached-d['coded_native']['live_leaves']-d['coded_native']['live_branches']
        assert physical>=0
        # Recompute totals from the exact immutable per-label primitive counts.
        # This supports earlier measurements that priced all common birth hash requests.
        traffic[path.parent.name]=dict(attempted=calls+birth['hashes'],memoized=cached+birth['unique_terms'],
            uncached_blocks=2*calls+3*birth['hashes'],memoized_blocks=2*cached+3*birth['unique_terms'],
            directory_bytes=len(directory)+birth['bytes'],with_locator=len(directory)+len(book)+birth['bytes'],
            transient_memo_terms=physical+birth['unique_terms']-birth['retained_nodes'],path_edges=d['path_union_edges'],
            update_forks=d['min_update_forks'],multiproof_siblings=d['multiproof_siblings'],
            rebuild_join_requests=d['requested_excess_reconfiguration_joins'],training_seconds=d['training_cpu'],
            directory_producer_seconds_excluding_common_birth=d['producer_cpu_including_training'],
            checked_updates=d['checked_updates'],future_information=d['future_information'],
            reconfigurations=sum(row['issued']>1 for row in d['training_and_reconfiguration']))
    (area/'summary.json').write_text(json.dumps(dict(birth=birth,references=baselines,traffic=traffic),indent=2)+'\n')
    for b in (False,True):
        rows=[(v,k) for k,v in traffic.items() if v['future_information']==b]
        print(case,'future' if b else 'causal',{f:min((v[f],k) for v,k in rows) for f in
              ('attempted','memoized_blocks','with_locator','update_forks')})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','noisy'))
    p.add_argument('--summary',action='store_true');args=p.parse_args()
    if args.summary:summary(args.case)
    else:main(args.case)
