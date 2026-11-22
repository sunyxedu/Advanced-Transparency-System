"""Space-bounded historical multiproofs with a shared upper tree and sampled lower pages."""


def ceil_log_ratio(x, y):
    return max(0, ((x + y - 1) // y - 1).bit_length())


def guaranteed_levels(occurrences, epochs, max_level, k, budget):
    """An all-input design; only the declared horizon, page dimensions and hash budget are inputs."""
    if min(occurrences, epochs, k) < 1 or min(budget,max_level) < 0:
        raise ValueError("positive source horizon and nonnegative batch budget required")
    if budget >= occurrences - 1:
        return set(), dict(guarantee=max(0, occurrences-1), top=0, stride=0)
    upper_work = min(k, budget // 2)
    cut_epochs = ceil_log_ratio(epochs,1)
    cut_leaves = ceil_log_ratio(occurrences,1+upper_work)
    cut = min(cut_epochs,cut_leaves,max_level)
    keep_top = cut_epochs <= cut_leaves
    top = 0 if keep_top or cut == max_level else max(0, (occurrences >> cut)-1)
    stride = 1
    bound = top
    for trial in range(2,cut+2):
        allowance = top + k * (((cut+trial)//trial)+1) * 4**(trial+1)
        if allowance <= budget:
            stride, bound = trial, allowance
    levels = set(range(0,cut,stride)) | {cut}
    if keep_top:
        levels.update(range(cut+1,max_level+1))
    assert bound <= budget
    return levels, dict(guarantee=bound, top=top, stride=stride, barrier=cut, upper_stored=keep_top)


def penalty(shapes, levels, k, numerator, denominator=1):
    """All-target Lagrange upper bound and a maximizing nonempty batch size for its supporting line."""
    if k<1 or numerator<0 or denominator<1:
        raise ValueError("invalid batch size or nonnegative price")
    fresh=[0]
    # Lexicographic ties return the smaller maximizing cardinality.
    best=[(-numerator,-1)]
    for level,a,b in shapes.nodes[1:]:
        fa,fb=fresh[a],fresh[b]
        fresh.append(0 if level in levels else denominator+fa+fb)
        ca,na=best[a]
        cb,nb=best[b]
        best.append(max((ca+cb,na+nb),(ca+fb,na),(fa+cb,nb)))
    candidates=[best[root] for root in shapes.roots if root is not None]
    if not candidates:
        return 0,0
    value,neg_size=max(candidates)
    return (value+k*numerator)//denominator,-neg_size


def certified(shapes,levels,k):
    """Combine integral cost bounds. A feasible multiplier certifies its bound even at a nonconcave kink."""
    from fractions import Fraction
    denominator=256
    high=denominator*max(shapes.sizes)
    low=0
    cheapest,_=penalty(shapes,levels,k,0)
    # For an increasing penalty, the maximizing cardinality is nonincreasing.
    while low<=high:
        mid=(low+high)//2
        price=Fraction(mid,denominator)
        bound,used=penalty(shapes,levels,k,price.numerator,price.denominator)
        cheapest=min(cheapest,bound)
        if used>k:
            low=mid+1
        elif used<k:
            high=mid-1
        else:
            break
    return cheapest


def exact(shapes,levels,k):
    rows=shapes.batches(levels,k)
    # The consumer may choose any nonempty set of at most k occurrence leaves.
    count=0
    best=-1
    for root in shapes.roots:
        if root is not None:
            for j,v in enumerate(rows[root][1:],1):
                if v>best:
                    best,count=v,j
    if not count:
        return 0,None,[]
    t,ranks,value=shapes.batch_witness(rows,count)
    assert value==best
    return best,t,ranks
