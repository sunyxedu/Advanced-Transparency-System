"""Differential historical reads, finite calendar lower-bound instances and multi-horizon producer costs."""

from array import array
from itertools import combinations
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import perf_counter
import json
from disk_prefix_moments import CalendarMoments,Packed,save
from prefix_moment_archive import P,ROOT,MomentArchive,transform,stride


def run():
    rng=Random(697);checked=0;placements=0
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'table'
        for profile in ('dense','critical','linear'):
            for cap in (None,55,1):
                x=MomentArchive(cap,profile);cal=CalendarMoments(cap or 67,profile)
                for n in (2,13,20,93,413,800):
                    rows=[rng.randrange(P) for _ in range(n-len(x.raw))];x.extend(rows);cal.extend(rows)
                save(x,path)
                with Packed(path) as table:
                    for _ in range(140):
                        n=rng.randrange(801);r=rng.randrange((cap or 67)+1)
                        assert x.prefix(n,r)[0]==table.prefix(n,r)[0]==cal.prefix(n,r)[0]==transform(x.raw[:n],0,0,r,direct=True)
                        checked+=1
    for mask in range(1,1<<7):
        dates=[i+1 for i in range(7) if mask>>i&1]
        for g in range(4):
            used=[];last=0
            for d in dates:
                if d-last>g:used.append(d);last=d
            best=next(k for k in range(len(dates)+1) if any(all(any(0<=d-c<=g for c in (0,*h)) for d in dates)
                      for h in combinations(range(1,dates[-1]+1),k)))
            assert best==len(used);placements+=1
    return dict(packed_prefix_reads=checked,offline_placement_oracles=placements)


if __name__=='__main__':print(json.dumps(run()))
