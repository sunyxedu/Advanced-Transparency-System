"""Linear price certificates for weighted original proof paths without enumerating request/descendant pairs."""

from itertools import accumulate

from native_query_coverage import Marginals
from packed_digit_runs import require


def path_prices(plan, demand, hard, marks, threshold):
    """Assign integer multiplicities to selectable nodes and count paths meeting each node below/at a threshold."""
    n = len(plan.hashes)
    require(type(threshold) is int and threshold>0 and len(marks)==n and
            all(type(m) is int and 0<=m<=threshold for m in marks), "invalid fractional native cache")
    width = threshold+1
    inside = [[0]*width for _ in range(n)]
    before = [[0]*width for _ in range(n)]
    totals = [0]*width
    for physical in range(1,n+1):
        i = plan.id_by_old[physical]
        if i in hard:
            continue
        mark = marks[i]
        below = inside[i]
        below[mark] = 1
        before[i][0] = demand[i]
        if i<plan.branch_rows:
            l,r = plan.pairs[i]
            for j in range(width-mark):
                below[j+mark] += inside[l][j]+inside[r][j]
        if demand[i]:
            for j,native in enumerate(below):
                totals[j] += demand[i]*native
    low = [0]*n
    tie = [0]*n
    for physical in range(n,0,-1):
        i = plan.id_by_old[physical]
        if i in hard:
            continue
        outer = before[i]
        below = inside[i]
        prefix = list(accumulate(below,initial=0))
        for j,count in enumerate(outer):
            low[i] += count*prefix[threshold-j]
            tie[i] += count*below[threshold-j]
        if i<plan.branch_rows:
            mark = marks[i]
            for child in plan.pairs[i]:
                if child not in hard:
                    for j in range(width-mark):
                        before[child][mark+j] += outer[j]
    # Convex path relaxation evaluated at marks/threshold.
    relaxed = sum((threshold-j)*x for j,x in enumerate(totals))
    return sum(totals[:-1]),totals[-1],low,tie,relaxed


def permutation_prices(plan, demand, hard, rows, order):
    """A modular lower bound on saved work; exact at every prefix of this purchase order."""
    state = Marginals(plan,demand,hard)
    gains = [0]*len(rows)
    for j in order:
        v = rows[j]
        gains[j] = state.gain(v)
        state.buy(v)
    return gains
