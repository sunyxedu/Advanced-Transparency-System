"""Certify a shared per-digest archive against all genuine sorted single-opening shapes."""

import argparse
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random

from check_snapshot_archive_shapes import witness
from check_snapshot_hash_archive import source_frames
from ct_cold_disclosure import TreeHash
from historical_digest_cache import Terms
from snapshot_hash_archive import Archive, read
import snapshot_archive_wire as disk


def trials():
    rng = Random(57692)
    checks = masks = minima = 0
    for size in (3, 5, 8, 12, 23, 64):
        raw = [i.to_bytes(4, 'big') for i in range(size)]
        full = Archive()
        keys = [rng.randrange(9) for _ in raw]
        for i in range(0, size, 3):
            end = min(i+3, size)
            full.publish(end, [(keys[j], j, TreeHash.leaf(raw[j])) for j in range(i,end)])
        dag = Terms(full)
        all_terms = set(range(1, len(dag.children)))
        for budget in (0, 1, 3, 6):
            chosen, _ = dag.prune(all_terms, budget)
            f,w,s = dag.evaluate(chosen)
            assert max(w[t] for t in dag.roots) <= budget
            for v in chosen:
                _, bad, _ = dag.evaluate(chosen - {v})
                assert max(bad[r] for r in dag.roots) > budget
            if len(all_terms) <= 15:
                optimum = dag.minimum(budget)
                for n in range(len(optimum)):
                    for subset in combinations(all_terms,n):
                        masks += 1
                        _,bad,_ = dag.evaluate(subset)
                        assert max(bad[r] for r in dag.roots) > budget
                minima += 1
            stripped = dag.materialize(full,chosen)
            blob,_ = disk.save(stripped)
            store = disk.load(blob, raw, sha256(blob).digest())
            observed = []
            for t, head in enumerate(full.heads):
                for j in range(head.count):
                    query = [(keys[j],j,j+1,True)]
                    snap = store.snapshot(t)
                    body = snap.prove(query,raw,positive_only=True)
                    assert body == full.snapshot(t).prove(query,raw,positive_only=True)
                    assert read(head,query,body) == (((j,raw[j]),),)
                    observed.append(snap.hashes)
                    checks += 1
            assert max(observed) == max(w[t] for t in dag.roots)
            assert sum(observed) == sum(s[t] for t in dag.roots)
    return dict(old_queries=checks,brute_smaller_sets=masks,verified_minima=minima)


def real(root,out):
    import check_scaled_go_trace as original
    from scaled_go_direct_source import CALENDAR
    from ct_balance_log import route
    from shared_window_service import read_questions
    import shared_window_codec as codec
    raw,_,labels,_,views,_,_ = original.build(root,save=False)
    events = source_frames(raw,labels,CALENDAR)
    full = Archive()
    for n, batch in zip(CALENDAR,events,strict=True):
        full.publish(n,batch)
    dag = Terms(full)
    groups = {}
    for name in ('previous-210','mixed-256','tip-single'):
        requests = read_questions(codec.decode((root/name/'request').read_bytes()))
        groups[name] = {}
        for t,_,_,key,lo,hi,last,aux in requests:
            assert views[t].mapping == aux
            groups[name].setdefault(t,[]).append((route(key),lo,hi,last))
    reports = {}
    for name,levels in [('gap39',(2,4,6,8)),('gap157',(3,7)),('all',range(len(full.level_pages)))]:
        before = dag.selected(levels)
        _,w,_ = dag.evaluate(before)
        budget = max(w[t] for t in dag.roots)
        kept, edits = dag.prune(before,budget)
        f,w,total = dag.evaluate(kept)
        epoch,rank,worst = dag.witness(f,w)
        sparse = dag.materialize(full,kept)
        wire,stats = disk.save(sparse)
        (out/(name+'.archive')).write_bytes(wire)
        restored = disk.load(wire,raw,sha256(wire).digest())
        witness(restored,full,epoch,[rank],raw,None,worst)
        all_sessions = {}
        for kind,bands in groups.items():
            fresh = 0
            for t,requests in bands.items():
                snap = restored.snapshot(t)
                proof = snap.prove(requests,raw)
                reference = full.snapshot(t).prove(requests,raw)
                assert proof == reference and read(full.heads[t],requests,proof) == read(restored.heads[t],requests,reference)
                fresh += snap.hashes
            all_sessions[kind] = fresh
        reports[name] = dict(initial_digest_count=len(before),retained_digest_count=len(kept),
                             budget=budget,maximum=worst,total=sum(total[r] for r in dag.roots),
                             worst_epoch=epoch,worst_rank=rank,ancestor_changes_examined=edits,
                             sessions=all_sessions,sha256=sha256(wire).hexdigest(),**stats)
    result = dict(source_records=len(raw),tuples=len(full.terms),nonempty_join_digests=len(dag.children)-1,
                  releases=len(CALENDAR),possible_requests=sum(h.count for h in full.heads),profiles=reports)
    (out/'checked.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=('test','large'))
    p.add_argument('--root',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    p.add_argument('--out',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22/individual'))
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    print(json.dumps(trials() if a.mode=='test' else real(a.root,a.out),sort_keys=True))
