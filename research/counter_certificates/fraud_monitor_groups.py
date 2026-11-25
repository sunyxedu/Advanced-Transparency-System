"""Exact miss probabilities for mixed singleton and sibling checks of multiple replacements."""

from fractions import Fraction
from itertools import combinations
import json
from math import comb

from fraud_monitor_frontier import Example,proper_headers


def choose(n,k):
    return comb(n,k) if 0<=k<=n else 0


def miss(m,full,half,doubles,singles):
    """Uniformly permute the pairs and flip each pair independently."""
    empty=m-full-half
    total=choose(m,doubles)*choose(m-doubles,singles)*(1<<singles)
    ways=choose(empty,doubles)*sum(choose(half,j)*choose(empty-doubles,singles-j)*(1<<(singles-j))
                                    for j in range(min(half,singles)+1))
    return Fraction(ways,total)


def game(pairs,hashes,leaf_reads,faults):
    """Rows are feasible monitor shapes; columns are adversarial fault shapes.

    Minimize z over row probabilities summing to one, with each weighted
    column <= z. The matrix entries below are exact rational numbers.
    """
    if min(pairs,hashes,leaf_reads)<0 or not 1<=faults<=2*pairs:
        raise ValueError('invalid audit budgets or replacement count')
    hashes=min(hashes,pairs)
    width=min(2*pairs,2*hashes+leaf_reads)
    rows={}
    for full in range(max(hashes,width-pairs),width//2+1):
        half=width-2*full
        rows[full,half]={}
        for doubles in range(max(0,faults-pairs),faults//2+1):
            singles=faults-2*doubles
            rows[full,half][doubles,singles]=miss(pairs,full,half,doubles,singles)
    return rows


def two_replacements(pairs,hashes,leaf_reads):
    """Optimal distribution over full-pair counts for two adversarial changes."""
    rows=game(pairs,hashes,leaf_reads,2)
    if len(rows)==1:
        shape=next(iter(rows))
        return {shape:Fraction(1)},max(rows[shape].values())
    width=2*min(hashes,pairs)+leaf_reads
    # Equalize coverage of a faulty double and two distinct faulty singles
    # at the second factorial moment of a uniformly inspected leaf subset.
    target=Fraction(width*(width-1),2*(2*pairs-1))
    lo,hi=min(shape[0] for shape in rows),max(shape[0] for shape in rows)
    target=max(Fraction(lo),min(Fraction(hi),target))
    small=target.numerator//target.denominator
    p=target-small
    weights={(small,width-2*small):1-p}
    if p:
        weights[small+1,width-2*(small+1)]=p
    return weights,max(sum(w*rows[shape][fault] for shape,w in weights.items()) for fault in next(iter(rows.values())))


def check():
    budgets=points=worlds=0
    for n in (4,8):
        ex=Example(n)
        m=n//2
        for e in range(1,n+1):
            by_shape={}
            for changed in combinations(range(n),e):
                w=ex.make_world(changed)
                assert w.source_roots==ex.good.source_roots
                assert proper_headers(w.candidate)==proper_headers(ex.good.candidate)
                for (a,b),h in w.truth.items():
                    assert (h.digest!=w.candidate[a,b].digest)==any(a<=i<b for i in changed)
                double=sum(2*j in changed and 2*j+1 in changed for j in range(m))
                by_shape.setdefault((double,e-2*double),[]).append(set(changed))
                worlds+=1
            for t in range(m+1):
                for q in range(n+1):
                    matrix=game(m,t,q,e)
                    for (full,half),row in matrix.items():
                        inspected=set(range(2*full))|{2*(full+j) for j in range(half)}
                        for fault,p in row.items():
                            family=by_shape[fault]
                            assert p==Fraction(sum(not (x&inspected) for x in family),len(family))
                            points+=1
                    if q==0:
                        assert max(next(iter(matrix.values())).values())==Fraction(choose(m-(e+1)//2,t),comb(m,t))
                    if e==2:
                        weights,rate=two_replacements(m,t,q)
                        assert sum(weights.values())==1
                        # For two faults every column is linear in expected
                        # full pairs. Check all endpoints and crossings afresh.
                        rows=list(matrix.values())
                        best=min(max(row.values()) for row in rows)
                        for x,y in combinations(rows,2):
                            d=x[1,0]-x[0,2]
                            f=y[1,0]-y[0,2]
                            if d*f<0:
                                prob=f/(f-d)
                                best=min(best,prob*x[0,2]+(1-prob)*y[0,2])
                        assert rate==best
                    budgets+=1
    weights,rate=two_replacements(4,1,3)
    assert weights=={(1,3):Fraction(4,7),(2,1):Fraction(3,7)} and rate==Fraction(3,28)
    return {'independent_replacement_worlds':worlds,'budget_games':budgets,'exact_shape_probabilities':points,
            'eight_leaves_one_hash_three_reads_two_faults_minimax_detection':str(1-rate)}


if __name__=='__main__':
    print(json.dumps(check()))
