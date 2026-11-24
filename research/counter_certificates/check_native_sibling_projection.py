"""Exhaust the projection targets on small levels, including hidden words the client never recovers."""

from hashlib import sha256
from itertools import combinations
from random import Random

from native_sibling_syndromes import moments,project,restore,xor


def check():
    rng=Random(6112)
    cases=0
    for n in (1,2,3,5,7,8,12,67,520):
        words=[sha256(rng.randbytes(39)).digest() for _ in range(n)]
        radius=min(n,5)
        sums=moments(range(n),words,radius)
        changed=rng.sample(range(n),min(5,n))
        new=words[:]
        for i in changed:
            new[i]=sha256(words[i]).digest()
        adjustment=moments(changed,[xor(words[i],new[i]) for i in changed],radius)
        assert [xor(v,d) for v,d in zip(sums,adjustment,strict=True)]==moments(range(n),new,radius)
        for r in range(1,radius+1):
            holes=list(combinations(range(n),r)) if n<=8 else [tuple(sorted(rng.sample(range(n),r))) for _ in range(10)]
            for E in holes:
                known={i:v for i,v in enumerate(words) if i not in E}
                wanted=[()] if r==0 else [E,E[::2],E[-1:],()]
                for M in wanted:
                    ys=project(n,E,M,sums)
                    assert len(ys)==len(M) and restore(n,known,E,M,ys)=={i:words[i] for i in M}
                    cases+=1
    return cases


if __name__=='__main__':
    print(check(),'native targeted side projections')
