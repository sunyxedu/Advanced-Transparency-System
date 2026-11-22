"""Exact two-range-prefix schedules by Wilber's concave least-weight subsequence algorithm."""

from immutable_range_ledger import Plan, as_weights, prefix, price


def left_minima(destinations, candidates, value):
    """SMAWK leftmost minima. Destination rows and time-ordered candidates must be totally monotone."""
    if not destinations:
        return {}
    reduced = []
    for i in candidates:
        while reduced:
            j = destinations[len(reduced)-1]
            if value(j,i) >= value(j,reduced[-1]):
                break
            reduced.pop()
        if len(reduced) < len(destinations):
            reduced.append(i)
    minima = left_minima(destinations[1::2],reduced,value)
    where = {candidate:k for k,candidate in enumerate(reduced)}
    lower = 0
    for k in range(0,len(destinations),2):
        j = destinations[k]
        upper = where[minima[destinations[k+1]]] if k+1<len(destinations) else len(reduced)-1
        i = reduced[lower]
        best = value(j,i)
        for offset in range(lower+1,upper+1):
            other = reduced[offset]
            v = value(j,other)
            if v<best:
                best,i = v,other
        minima[j] = i
        lower = upper
    return minima


def two_ranges(tariff, weights=None, *, singletons=(), stats=None):
    """Pay any nonnegative per-endpoint cover charge and force selected prefixes to have one range."""
    n = tariff.epochs
    q = prefix(as_weights(tariff,weights))
    required = sorted(set(singletons))
    if any(type(t) is not int or not 1 <= t <= n for t in required):
        raise ValueError("invalid required singleton prefix")
    parents = [-1]*n
    f, pred = [0]*(n+1), [0]*(n+1)
    calls = slabs = 0
    direct = [0] + [tariff.interval(0,s) for s in range(1,n+1)]

    def score(j,i):
        nonlocal calls
        if i >= j:
            # Strictly increasing padding keeps the partially defined triangle totally monotone.
            return 1,i
        calls += 1
        s = i+1
        return 0,f[i]+direct[s]+tariff.star(s,j)+q[s]-q[i]+2*(q[j]-q[s])

    boundaries = sorted({1,n+1,*required})
    for first,next_first in zip(boundaries,boundaries[1:]):
        r = c = first-1
        end = next_first-1
        while c < end:
            slabs += 1
            p = min(2*c-r+1,end)
            out = left_minima(range(c+1,p+1),range(r,c+1),score)
            for j,i in out.items():
                f[j],pred[j] = score(j,i)[1],i
            competing = left_minima(range(c+2,p+1),range(c+1,p),score)
            for j in range(c+2,p+1):
                i = competing[j]
                potential = score(j,i)[1]
                if potential < f[j]:
                    f[j],pred[j] = potential,i
                    r,c = c+1,j
                    break
            else:
                c = p
        j = end
        while j >= first:
            i = pred[j]
            s = i+1
            parents[i] = 0
            parents[s:j] = [s]*(j-s)
            j = i
    if stats is not None:
        stats.update(bin_queries=calls, slabs=slabs, direct_queries=n)
    plan = Plan(tuple(parents),f[-1])
    assert price(tariff,plan.parents,weights) == plan.cost
    return plan


def two_range_frontier(tariff):
    """For each exact number of one-range prefixes, minimize native build blocks.

    A plan with k bins uses exactly 2E-k original range assumptions across all
    prefix fusions. The layered bin DP has a Monge matrix at every fixed k.
    """
    n=tariff.epochs
    if not n:
        return {0:Plan((),0)}
    direct=[0]+[tariff.interval(0,s) for s in range(1,n+1)]
    prev=[0]+[direct[1]+tariff.star(1,j) for j in range(1,n+1)]
    choices=[None,[0]*(n+1)]
    first=(0,)+(1,)*(n-1)
    results={1:Plan(first,prev[n])}
    for k in range(2,n+1):
        def val(j,i):
            if i>=j:
                return 1,i
            return 0,prev[i]+direct[i+1]+tariff.star(i+1,j)
        args=left_minima(range(k,n+1),range(k-1,n),val)
        step=[0]*(n+1)
        now=[0]*(n+1)
        for j,i in args.items():
            now[j]=val(j,i)[1]
            step[j]=i
        choices.append(step)
        p=[-1]*n
        j=n
        for d in reversed(range(1,k+1)):
            i=choices[d][j]
            p[i]=0
            p[i+1:j]=[i+1]*(j-i-1)
            j=i
        assert j==0
        results[k]=Plan(tuple(p),now[n])
        prev=now
    return results
