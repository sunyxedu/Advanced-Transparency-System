"""Check the historical repair archive against direct sums, including mid-grid appends and adverse masks."""

from array import array
import argparse,json
from random import Random
from time import perf_counter
from prefix_moment_archive import P,G,ROOT,build,transform,MomentArchive,stride


def test():
    assert all(pow(G,(P-1)//f,P)!=1 for f in (2,3,5,17,257,65537))
    rng=Random(716)
    checks=0
    for cap in (1,2,3,7,15,32,71):
        rows=[rng.randrange(P) for _ in range(123)]
        ref=MomentArchive(cap)
        start=0
        for end in (1,5,35,36,72,len(rows)):
            ref.extend(rows[start:end]);start=end
            for _ in range(28):
                n=rng.randrange(end+1);r=rng.randrange(cap+1)
                got,cost=ref.prefix(n,r)
                assert list(got)==[sum(v*pow(G,i*j,P) for i,v in enumerate(rows[:n]))%P for j in range(r)]
                if r:assert cost<stride(r.bit_length()-1,'linear')
                checks+=1
        before=tuple(b.prefix.tobytes() for b in ref.bands)
        try:ref.extend(iter([123,-1]))
        except ValueError:pass
        else:raise AssertionError('invalid field sequence')
        assert tuple(b.prefix.tobytes() for b in ref.bands)==before and list(ref.raw)==rows
    for n,m in ((720,241),(255,512),(1025,300)):
        src=array('Q',(rng.randrange(P) for _ in range(n)))
        assert transform(src,51234,33,m)==transform(src,51234,33,m,direct=True)
    return dict(historical_prefixes=checks,ntt_controls=3)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',action='store_true')
    a=p.parse_args()
    if a.build:build()
    print(json.dumps(test()))
