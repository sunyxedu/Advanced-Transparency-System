"""Enumerate prospective source-acquisition schedules and compare against both exact search structures."""

from itertools import combinations
from random import Random
from shared_release_tariff import Stage,evaluate,schedule,simple_schedule


def exhaustive(stages):
    valid=[i for i,s in enumerate(stages) if s.direct is not None or s.resume is not None]
    return min(evaluate(stages,sel).cost for j in range(len(valid)+1) for sel in combinations(valid,j))


def main():
    rng=Random(932039);count=0
    for simple in (False,True):
        for _ in range(300):
            stages=[];r=0
            for i in range(rng.randrange(1,11)):
                r+=rng.randrange(1,9);d=rng.choice([None,rng.randrange(40)]);h=d if simple else rng.choice([None,rng.randrange(40)])
                clients=tuple((0 if simple else rng.randint(0,r),rng.randrange(1,5)) for _ in range(rng.randrange(5)))
                stages.append(Stage(r,clients,d,h,rng.randrange(20)))
            p=schedule(stages);assert exhaustive(stages)==p.cost
            if simple:assert simple_schedule(stages).cost==p.cost
            count+=1
    # An expensive restart can still be worth issuing only on its own busy date.
    x=[Stage(20,((0,1),),20,100,1),Stage(40,((0,10),),2,100,3),Stage(50,((0,1),),None,None)]
    p=schedule(x);assert p.selected==(1,) and not p.restart_records
    empty=schedule(());assert empty.cost==simple_schedule(()).cost==0
    for n in (30,100,999):
        gates=[Stage(i*3,((0,rng.randrange(1,8)),),k,k,rng.randrange(10000)) for i,k in enumerate(rng.randrange(n) for j in range(n))]
        assert schedule(gates).cost==simple_schedule(gates).cost
    print(count,'exhaustive tariff optima, arbitrary available prior states and independent simplified schedulers')


if __name__=='__main__':main()
