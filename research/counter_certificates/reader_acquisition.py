"""Stopping-time tariffs for a verified native reader whose returned raw data reduces enrollment cost."""

from fractions import Fraction
from math import expm1, log1p

from packed_digit_runs import require


def costs(budget, selective, deposits):
    require(type(budget) is int and budget>0 and len(selective)==len(deposits) and selective,
            'invalid full-enrollment price or empty schedule')
    a=[0]
    r=[0]
    for paid,credit in zip(selective,deposits):
        require(type(paid) is int and type(credit) is int and 0<=credit<=paid,'invalid incremental fee')
        a.append(a[-1]+paid)
        r.append(r[-1]+paid-credit)
    require(a[-1]-r[-1]<=budget,'more credit than full enrollment')
    return a,r


def optimal_stop(budget,selective,deposits):
    """Exact finite minimax distribution. Index m+1 represents serving every request selectively."""
    a,r=costs(budget,selective,deposits)
    m=len(selective)
    c=next((i for i in range(1,m+1) if a[i]>=budget),None)
    if c is None:
        return Fraction(1),{m+1:Fraction(1)}
    terminal=min(a[-1],budget+r[c-1])
    last=c if budget+r[c-1]<a[-1] else m+1
    total=Fraction(0)
    benefit=Fraction(0)
    rates={}
    for i in range(1,c):
        buy=budget+r[i-1]
        if buy>=terminal:
            break
        rate=(1+total)*Fraction(a[i]-a[i-1],buy-a[i])
        total+=rate
        benefit+=rate*(terminal-buy)
        rates[i]=rate
    slack=Fraction(terminal-budget,budget+benefit)
    policy={i:slack*v for i,v in rates.items() if slack*v}
    left=1-sum(policy.values())
    require(left>=0,'oversubscribed earliest purchase')
    if left:
        policy[last]=left
    return 1+slack,policy


def unknown_threshold(credit_fraction, uniform):
    """Use an independently fixed minimum deposit fraction and one private uniform random variate."""
    rho=credit_fraction
    require(0<=rho<=1 and 0<=uniform<=1,'invalid deposit fraction or threshold variate')
    if rho==1:
        return 1.0,1.0
    # Compute (1-rho)^(1/rho) with its continuous limit at zero.
    exponent=log1p(-rho)/rho if rho else -1.0
    ratio=-1.0/expm1(exponent)
    y=log1p(uniform/(ratio-1))
    threshold=-expm1(-rho*y)/rho if rho else y
    return min(1.0,max(0.0,threshold)),ratio
