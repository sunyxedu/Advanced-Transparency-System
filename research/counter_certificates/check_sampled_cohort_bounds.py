"""Enumerate the independent split coins and compare noisy online partition costs to arbitrary partitions."""

from collections import Counter
from itertools import product
from math import log2
from random import Random


def mass(groups):
    size = sum(groups.values())
    return sum(n*log2(size/n) for n in groups.values()) if size else 0.0


def test(keys,frames,labels,p):
    births = [next((e for e,a in enumerate(frames) if k in a),len(frames)) for k in keys]
    base = [births[k] for k in keys]
    comparator = [(births[k],labels[k]) for k in keys]
    groups = Counter(comparator)
    start = mass(Counter(base))
    base_entropy = mass(groups)-start
    mismatch_entropy = 0
    R = 0
    for changed in frames:
        bits = [(comparator[k],k in changed) for k in keys]
        delta = mass(Counter(bits))-mass(groups)
        mismatch_entropy += delta
        R += len(set(bits))>len(groups)
    conditional = final = noise_factor = 0.
    G = len(groups)
    for flips in product((0,1),repeat=len(frames)):
        prob = p**sum(flips)*(1-p)**(len(flips)-sum(flips))
        prior = list(base)
        prefix = start
        noise = 0
        for choice,changed in zip(flips,frames):
            after = [(prior[k],k in changed) for k in keys]
            step = mass(Counter(after))-prefix
            assert step >= -1e-8
            conditional += prob*step
            if choice:
                noise += len({(comparator[k],k in changed) for k in keys})>G
                prior = after
                prefix += step
            assert len(set(prior))<=G*(1<<noise)
            touched = len({prior[k] for k in changed})
            assert touched<=len({comparator[k] for k in changed})*(1<<noise)
        final += prob*(prefix-start)
        noise_factor += prob*(1<<noise)
    assert abs(p*conditional-final)<1e-7
    assert conditional<=base_entropy/p+mismatch_entropy+1e-7
    assert abs(noise_factor-(1+p)**R)<1e-8


if __name__=='__main__':
    rng = Random(99643)
    count = 0
    for n in range(2,9):
        keys = list(range(n))
        for e in (3,5,7):
            for _ in range(4):
                frames = [{k for k in keys if rng.randrange(3)==0} for _ in range(e)]
                labels = [rng.randrange(3) for k in keys]
                for p in (0.125,0.5,1.0):
                    test(keys,frames,labels,p)
                    count+=1
    print(count,'fixed noisy workloads, comparator partitions and sampling probabilities; all coin traces')
