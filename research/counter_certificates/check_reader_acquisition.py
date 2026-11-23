"""Compare the linear stopping-time solution to an independently constructed matrix game."""

from random import Random
from math import isclose
import numpy as np
from scipy.optimize import linprog

from reader_acquisition import optimal_stop, unknown_threshold


def verify(b, fees, dollars):
    n=len(fees)
    a=np.cumsum(fees)
    r=np.cumsum([x-y for x,y in zip(fees,dollars)])
    matrix=np.array([[b+(r[k-1] if k else 0) if j>=k else a[j] for k in range(n+1)] for j in range(n)])
    opt=np.minimum(b,a)
    ratio,x=optimal_stop(b,fees,dollars)
    probability=np.array([float(x.get(k+1,0)) for k in range(n+1)])
    assert np.all(matrix@probability <= float(ratio)*opt+1e-8) and isclose(probability.sum(),1)
    game=linprog([0]*(n+1)+[1],A_ub=np.column_stack((matrix,-opt)),b_ub=[0]*n,
                 A_eq=np.array([[1]*(n+1)+[0]]),b_eq=[1],bounds=[(0,None)]*(n+1)+[(1,None)],method='highs')
    assert game.success and isclose(game.fun,float(ratio),abs_tol=1e-8)


def check():
    rng=Random(2791)
    for _ in range(600):
        b=rng.randrange(1,60)
        fees=[rng.randrange(0,30) for _ in range(rng.randrange(1,15))]
        rem=b;ds=[]
        for fee in fees:
            d=rng.randrange(min(rem,fee)+1);ds.append(d);rem-=d
        verify(b,fees,ds)
    # Integrate the actual threshold policy for continuous proportional prices, with several stopping horizons.
    for rho in (0,.01,.1,.25,.5,.8,.99,1):
        samples=10001
        prices=[unknown_threshold(rho,(i+.5)/samples)[0] for i in range(samples)]
        ratio=unknown_threshold(rho,.5)[1]
        for horizon in (.05,.25,.6,.95,1,2,100):
            avg=sum(1+(1-rho)*v if v<=horizon else horizon for v in prices)/samples
            assert abs(avg / min(horizon,1)-ratio) < .002
    print('600 independent finite matrix games and 56 continuous stopping checks passed')


if __name__=='__main__':
    check()
