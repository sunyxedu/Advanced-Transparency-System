"""Exercise preimage-free historical order statistics against independently sorted native tuples."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_snapshot_hash_archive import source_frames
from historical_occurrence_ranks import HistoricalRanks
from snapshot_hash_archive import read
import snapshot_archive_wire as disk


def check():
    rng=Random(806)
    tests=0
    for total in (0,1,3,32,63,64,65,255,256,513):
        terms={(rng.randrange(49),p//3) for p in range(total)}
        ranker=HistoricalRanks(terms)
        for end in range(total//3+3):
            known=sorted((k,p) for k,p in terms if p<end)
            for i,x in enumerate(known):
                assert ranker.select(end,i)==x and ranker.rank(end,x)==i
                tests+=1
            for x in ((0,0),(55,1),(10,125)):
                assert ranker.rank(end,x)==bisect_left(known,x)
            try:
                ranker.select(end,len(known))
            except ValueError:
                pass
            else:
                raise AssertionError("nonexistent old occurrence accepted")
    return dict(independent_old_order_statistics=tests)


def real(root,archive_file):
    import check_scaled_go_trace as source
    from scaled_go_direct_source import CALENDAR
    raw,_,labels,_,_,_,_=source.build(root,save=False)
    data=archive_file.read_bytes()
    server=disk.load(data,raw,sha256(data).digest())
    ranks=HistoricalRanks(server.terms)
    events=source_frames(raw,labels,CALENDAR)
    rng=Random(1331)
    opened=returned=0
    worst=0
    for t, rows in enumerate(events,1):
        h=server.heads[t]
        if not h.count:
            continue
        ix=sorted({0,h.count-1,*(rng.randrange(h.count) for _ in range(17))})
        for j in ix:
            key,pos=ranks.select(h.size,j)
            assert ranks.rank(h.size,(key,pos))==j
            q=[(key,pos,pos+1,False)]
            snap=server.snapshot(t)
            proof=snap.prove(q,raw,positive_only=True)
            answers=read(h,q,proof)
            assert answers==tuple(((lo,raw[lo]),) for _,lo,_,_ in q)
            assert snap.hashes<=39
            opened+=1
            returned+=sum(map(len,answers))
            worst=max(worst,snap.hashes)
    return dict(raw_records=len(raw),calendar=len(CALENDAR),occurrences=len(ranks.ordered),old_rank_requests=opened,
                returned=returned,maximum_observed=worst,source_references=len(ranks.positions),
                ordinal_word_bytes_if_64bit=8*len(ranks.positions),level_count=len(ranks.levels),
                packed_wavelet_bytes=ranks.packed_rank_bytes(),declared_archive_sha256=sha256(data).hexdigest())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('test','large'))
    p.add_argument('--root',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    p.add_argument('--archive',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22/individual/gap39.archive'))
    a=p.parse_args()
    print(json.dumps(check() if a.action=='test' else real(a.root,a.archive),sort_keys=True))
