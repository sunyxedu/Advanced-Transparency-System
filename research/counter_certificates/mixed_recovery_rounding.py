"""Fractional information bounds and one-extra-hash rounding for two integral native recovery families."""

from collections import Counter
from fractions import Fraction


def incidence_groups(periods):
    return Counter(((1 << (b-a+1))-1) << a for a,b in periods)


def _dates(mask):
    while mask:
        bit=mask & -mask
        yield bit.bit_length()-1
        mask-=bit


def _inputs(groups,budgets):
    if any(type(x) is not int or x<0 for x in budgets):
        raise ValueError("invalid original date budget")
    if any(type(s) is not int or not 0<s<(1<<len(budgets)) or type(m) is not int or m<=0 for s,m in groups.items()):
        raise ValueError("invalid native support group")


def date_totals(groups, amounts, epochs):
    counts=[0]*epochs
    for mask,value in zip(groups,amounts,strict=True):
        for t in _dates(mask):
            counts[t]+=value
    return counts


def verify_fraction(groups, budgets, retained, prices):
    if len(prices)!=len(budgets) or len(retained)!=len(groups):
        raise ValueError("different fractional archive or date scopes")
    _inputs(groups,budgets)
    if any(p<0 for p in prices):
        raise ValueError("invalid date budget or information price")
    if any(not (0<=v<=m) for v,m in zip(retained,groups.values(),strict=True)):
        raise ValueError("fractional cache not within group capacity")
    misses=date_totals(groups,(m-v for m,v in zip(groups.values(),retained,strict=True)),len(budgets))
    if any(a>b for a,b in zip(misses,budgets,strict=True)):
        raise ValueError("fractional archive exceeds allowed native work")
    bound=sum(m*min(1,sum(prices[t] for t in _dates(s))) for s,m in groups.items())-sum(
        b*p for b,p in zip(budgets,prices,strict=True))
    if sum(retained)!=bound:
        raise ValueError("primal and information lower bound differ")
    return bound


def fractional_archive(groups, budgets):
    """Return exact rational primal and dual solutions. Numerical candidates require exact certification."""
    from scipy.optimize import linprog
    from scipy.sparse import csc_matrix
    _inputs(groups,budgets)
    if not groups:
        prices=[0]*len(budgets)
        return [],prices,verify_fraction(groups,budgets,[],prices)
    indices=[]
    ends=[0]
    for mask in groups:
        indices.extend(_dates(mask))
        ends.append(len(indices))
    edges=csc_matrix(([-1]*len(indices),indices,ends),shape=(len(budgets),len(groups)))
    active=date_totals(groups,groups.values(),len(budgets))
    rhs=[b-m for b,m in zip(budgets,active,strict=True)]
    rough=linprog([1]*len(groups),A_ub=edges,b_ub=rhs,bounds=[(0,n) for n in groups.values()],method="highs-ds")
    if rough.success:
        for limit in (256,65536,1<<24):
            retained=[Fraction(x).limit_denominator(limit) for x in rough.x]
            prices=[Fraction(-x).limit_denominator(limit) for x in rough.ineqlin.marginals]
            try:
                value=verify_fraction(groups,budgets,retained,prices)
            except ValueError:
                continue
            return retained,prices,value
    # Rare ambiguous numerical bases are solved again over the rationals.
    from sympy.solvers.simplex import linprog as exact_lp
    matrix=edges.toarray().tolist()
    _,x=exact_lp([1]*len(groups),matrix,rhs,bounds=[(0,n) for n in groups.values()])
    width=len(budgets)
    dual=[]
    for j,mask in enumerate(groups):
        row=[-int(bool(mask&(1<<t))) for t in range(width)]+[int(j==k) for k in range(len(groups))]
        dual.append(row)
    _,y=exact_lp([*budgets,*(-m for m in groups.values())],dual,[0]*len(groups),
                 bounds=[(0,1)]*(width+len(groups)))
    retained,prices=list(map(Fraction,x)),list(map(Fraction,y[:width]))
    return retained,prices,verify_fraction(groups,budgets,retained,prices)


def split_rounding(left, right, budgets):
    """Split fractional retained counts across two distinct term families; each integer oracle receives its own caps."""
    _inputs(left,budgets)
    _inputs(right,budgets)
    combined=Counter(left)
    combined.update(right)
    retained,prices,value=fractional_archive(combined,budgets)
    lookup=dict(zip(combined,retained,strict=True))
    keep_left=[min(n,lookup[s]) for s,n in left.items()]
    keep_right=[lookup[s]-min(left.get(s,0),lookup[s]) for s in right]
    caps=[]
    for groups,amount in ((left,keep_left),(right,keep_right)):
        loads=date_totals(groups,(n-x for n,x in zip(groups.values(),amount,strict=True)),len(budgets))
        caps.append([-(-x//1) for x in loads])
    if any(a+b>cap+1 for a,b,cap in zip(*caps,budgets,strict=True)):
        raise ValueError("two-family rounding exceeded one extra native evaluation")
    return tuple(caps),value,prices
