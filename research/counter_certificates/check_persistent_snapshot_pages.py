"""Compare bounded modification boxes, time-indexed pages and direct source routing on arbitrary old roots."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter

from check_snapshot_hash_archive import source_frames
from ct_cold_disclosure import TreeHash
from persistent_snapshot_pages import Persistent
from snapshot_hash_archive import Archive,read,sampling
import snapshot_archive_wire as disk


def descriptor(h):
    return h.size,h.count,h.digest


def test():
    rng=Random(713)
    checks=regrids=redirects=0
    for n in (18,75,380,1152):
        raw=[i.to_bytes(4,'big') for i in range(n)]
        samples=[Archive(),Archive(3),Archive(budget=45000),Archive(levels=(1,3))]
        serial=Archive(bulk=False)
        batches=[]
        pos=0
        while pos<n:
            stop=min(n,pos+rng.randrange(1,6))
            entries=[(rng.randrange(3),i,TreeHash.leaf(raw[i])) for i in range(pos,stop)]
            entries+= [(4,i,TreeHash.leaf(raw[i])) for i in range(pos,stop) if i%3==0]
            rng.shuffle(entries)
            batches.append((stop,entries))
            serial.publish(stop,entries)
            pos=stop
        for store in samples:
            for end,entries in batches:
                store.publish(end,entries)
            assert store.heads==serial.heads
            blob,_=disk.save(store)
            offline=disk.load(blob,raw,sha256(blob).digest())
            boxed=Persistent.from_archive(offline)
            regrids+=sum(w['resampling_hashes'] for w in store.work)
            redirects+=boxed.redirections
            boxed.finish()
            for t,h in enumerate(store.heads):
                assert descriptor(boxed.heads[t])==descriptor(h)
                for last in (False,True):
                    k=rng.randrange(6)
                    x,y=sorted((rng.randrange(h.size+1),rng.randrange(h.size+1)))
                    q=[(k,x,y,last)]
                    a=store.snapshot(t);b=boxed.snapshot(t)
                    native=a.prove(q,raw)
                    assert b.prove(q,raw)==native and a.hashes==b.hashes
                    expected=store.snapshot(t).prove_by_rank(q,raw)
                    assert expected==native and read(h,q,native)==read(boxed.heads[t],q,expected)
                    checks+=1
            assert all(len(node.changes)<=2 for node in boxed.nodes)
            assert boxed.copies<=boxed.edits+len(store.pages)
    assert redirects and regrids
    return dict(old_point_and_range_checks=checks,propagated_updates=redirects,regridding_hashes=regrids)


def real(root,out):
    import check_scaled_go_trace as original
    from scaled_go_direct_source import CALENDAR
    from shared_window_service import read_questions
    from ct_balance_log import route
    import shared_window_codec as codec
    raw,_,labels,_,views,_,_=original.build(root,save=False)
    events=source_frames(raw,labels,CALENDAR)
    reports={}
    full=None
    for name,store in [('full',Archive()),('sparse',Archive(levels=(1,3,4,5,6,7,8,9))),
                       ('limited',Archive(budget=45000)),('serial',Archive(bulk=False))]:
        t0=perf_counter()
        for size,entries in zip(CALENDAR,events,strict=True):
            store.publish(size,entries)
        build=perf_counter()-t0
        if full is None:
            full=store
        assert store.heads==full.heads
        t0=perf_counter()
        boxed=Persistent.from_archive(store)
        install=perf_counter()-t0
        boxed.finish()
        metrics={}
        for which in ('previous-210','mixed-256','tip-single'):
            requests=read_questions(codec.decode((root/which/'request').read_bytes()))
            groups={}
            for i,n,h,k,lo,hi,last,aux in requests:
                assert views[i].mapping==aux and hi<=n<=views[i].size
                groups.setdefault(i,[]).append((route(k),lo,hi,last))
            total=0
            for epoch,q in groups.items():
                old=store.snapshot(epoch)
                new=boxed.snapshot(epoch)
                expected=old.prove(q,raw)
                assert new.prove(q,raw)==expected and new.hashes==old.hashes
                assert read(full.heads[epoch],q,expected)==read(boxed.heads[epoch],q,expected)
                total+=new.hashes
            metrics[which]=total
        reports[name]=dict(source_rows=len(raw),tuples=len(store.terms),epoch_pages=len(store.pages),build_seconds=build,
                           routing_pages=sum(w['routing_pages'] for w in store.work),storage=store.storage(),
                           copies=boxed.copies,physical_pages=len(boxed.nodes),boxed_modifications=sum(len(n.changes) for n in boxed.nodes),
                           additional_redirections=boxed.redirections,logical_installer_edits=boxed.edits,
                           install_seconds=install,worst_modifications_lookup=max(len(n.changes) for n in boxed.nodes),
                           publication_hashes=sum(w['internal_hashes'] for w in store.work),
                           extra_grid_hashes=sum(w['resampling_hashes'] for w in store.work),sessions=metrics)
    (out/'persistence.json').write_text(json.dumps(reports,sort_keys=True,indent=2)+'\n')
    return {k:[v['physical_pages'],v['routing_pages'],v['publication_hashes']] for k,v in reports.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('test','large'))
    p.add_argument('--source',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    p.add_argument('--out',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(test() if a.action=='test' else real(a.source,a.out),sort_keys=True))
