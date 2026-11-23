"""Enumerate post-hoc native digest banks and adaptive layouts, independently of the lifetime estimates."""

from functools import lru_cache
from itertools import combinations
from math import comb, exp
from random import Random

from online_cohort_learning import shapes


def archive_oracle(layouts, updates, n, groups):
    nodes = {}
    seen = set()
    history = []

    def construct(t):
        if type(t) is int:
            return ('key',t,int(t in seen))
        left,right = construct(t[0]),construct(t[1])
        tag = nodes.setdefault((left,right),len(nodes))
        return tag

    for layout,batch in zip(layouts,updates,strict=True):
        seen.update(batch)
        history.append((construct(layout),frozenset(seen)))
    children = {v:k for k,v in nodes.items()}
    roots = {r for r,_ in history}
    possible = sorted(set(children)-roots)
    frontier = {}
    audits = 0
    for bits in range(1<<len(possible)):
        bank = {v for i,v in enumerate(possible) if bits>>i&1}
        @lru_cache(None)
        def fresh(x):
            return 0 if type(x) is tuple or x in bank else 1+sum(fresh(y) for y in children[x])
        @lru_cache(None)
        def point_budget(x):
            if type(x) is tuple:
                return 0
            a,b = children[x]
            return max(fresh(a)+point_budget(b),fresh(b)+point_budget(a))
        T = max(point_budget(root) for root,_ in history)
        frontier[T] = min(frontier.get(T,n*n),len(bank))
        for root,changed in history:
            required = retained = 0
            def mass(x):
                nonlocal required,retained
                if type(x) is tuple:
                    return int(x[1] not in changed)
                a,b = children[x]
                k = mass(a)+mass(b)
                if x != root:
                    required += min(k,groups)
                if x in bank:
                    retained += min(k,groups)
                return k
            R = mass(root)
            assert required <= (T+1)*(R+retained)
            audits += 1
        fresh.cache_clear()
        point_budget.cache_clear()
    return audits,frontier


def audit():
    rng = Random(77014)
    banks = 0
    for n in (4,5):
        layouts = shapes(tuple(range(n)))
        for _ in range(30):
            order = rng.sample(range(n),n)
            step = n//2
            seq = [(),tuple(order[:step]),tuple(order[step:])]
            checked,_ = archive_oracle(rng.choices(layouts,k=len(seq)),seq,n,2)
            banks += checked
    tails = 0
    for G in range(2,16):
        for s in (1,2,5):
            R = s*G
            for k in range(1,R+1):
                m = min(k,G)
                survive = [comb(R-j*s,k)/comb(R,k) if R-j*s>=k else 0.0 for j in range(G+1)]
                for v in (G,2*G,3*G,5*G):
                    expected = sum((survive[j]-(survive[j+1] if j<G else 0.))*
                                   max(0,m*(j+1)-v) for j in range(G+1))
                    assert expected <= G*exp(1-v/G)+1e-11
                    tails += 1
    print(banks,'root/cache inequalities and',tails,'finite first-use excess-lifetime bounds')


if __name__=='__main__':
    audit()
