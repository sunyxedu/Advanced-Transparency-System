"""Falsify the reserved-eighth bounds, exact finite Kraft obstruction and bounded migration rule."""

from hashlib import sha256
import json
from random import Random

from age_biased_catalogue import read,read_many
from omega_age_catalogue import omega_geometry,omega_mass_run
from reserved_age_catalogue import ReservedCatalogue,boundary,reserved_geometry,reserved_root


def admissible(n,old,current):
    g=omega_geometry(n)
    ceiling=(n-1).bit_length()+current
    scale=max(g.B+old,ceiling)
    total=0
    for start,end in zip(g.starts,[*g.starts[1:],n],strict=True):
        width=min(omega_mass_run(start)[0]+old,ceiling)
        total+=(end-start)<<(scale-width)
    return total<=1<<scale


def check():
    q=omega_geometry(256)
    assert (q.coord(4),q.coord(30))==(2<<q.B,3<<q.B)
    failures={}
    for a,b in ((2,1),(2,2),(2,3),(3,0),(3,1)):
        failures[f'{a},{b}']=next((1<<j for j in range(60) if not admissible(1<<j,a,b)),None)
    assert failures['2,3'] is None and failures['3,1'] is None
    assert failures['2,2'] is not None and failures['3,0'] is not None
    previous=0
    largest=0
    for n in range(1,200001):
        s=boundary(n)
        assert previous<=s<=previous+8
        largest=max(largest,s-previous)
        previous=s
    for j in range(1,64):
        n=1<<j
        assert boundary(n-1)<=boundary(n)<=boundary(n-1)+8
    rng=Random(1989)
    values=[]
    archive=ReservedCatalogue()
    tests=joins=0
    for raw in range(1,320):
        count=len(values)
        new=[sha256(f'{raw}-{j}'.encode()).digest() for j in range(raw%7)]
        patch={k:sha256(f'update-{raw}-{k}'.encode()).digest() for k in rng.sample(range(count),min(count,raw%5))}
        for k,v in patch.items():
            values[k]=v
        values.extend(new)
        n=len(values)
        h=archive.publish(raw,new,rewrite=patch)
        joins+=archive.last_work['native_joins']
        assert h.digest==reserved_root(values)
        g=reserved_geometry(n)
        if n<220 or raw%27==0:
            for i in range(n):
                d=len(g.path(i))
                assert d<=min(omega_mass_run(i)[0]+2,(n-1).bit_length()+3)
            tests+=n
        ids=sorted({0,n//2,n-1})
        assert read_many(n,{i:values[i] for i in ids},archive.prove_many(ids),scheme=reserved_geometry)==h.digest
        for i in ids:
            assert read(n,i,values[i],archive.prove(i),scheme=reserved_geometry)==h.digest
    return dict(actual_native_publications=raw,count=len(values),native_joins=joins,individual_depths_checked=tests,
                maximum_per_append_moves_through_200000=largest,first_impossible_power_of_two_by_deadline=failures)


if __name__=='__main__':
    print(json.dumps(check(),sort_keys=True))
