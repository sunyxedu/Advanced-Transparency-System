"""Enumerate all offline contacts and adversarial per-release deadline calendars."""

from itertools import combinations
from random import Random
from carry_gap_contact import earliest_left,measured,separable,fewest_contacts


def brute(table,dates,deadlines,avail,span):
    n=len(dates)-1
    if n not in avail: return None
    best=None
    for count in range(len(avail)):
        for chosen in combinations(sorted(set(avail)-{n}),count):
            total=0;i=0
            for j in (*chosen,n):
                if ((span and j-i>span) or any(dates[j]>d for d in deadlines[i:j])
                        or not table.get((i,j))): break
                total+=min(table[i,j].values())
                i=j
            else:
                best=total if best is None else min(best,total)
    return best


def checks():
    rng=Random(5307);runs=0
    for n in range(1,10):
        for _ in range(180):
            dates=[0]
            for j in range(n):dates.append(dates[-1]+rng.randrange(1,8))
            deadlines=[rng.randrange(dates[i+1],dates[-1]+6) for i in range(n)]
            allowed={i for i in range(1,n+1) if rng.randrange(5)}
            span=rng.choice([None,1,2,n])
            bands=earliest_left(dates,deadlines,span)
            for j in range(1,n+1):
                matches=[i for i in range(j) if (not span or j-i<=span)
                         and all(dates[j]<=d for d in deadlines[i:j])]
                assert matches==list(range(bands[j],j))
            arms={str(k):([rng.randrange(-3,12) if rng.randrange(4) else None for _ in dates],
                         [rng.randrange(4,19) if rng.randrange(5) else None for _ in dates]) for k in range(3)}
            table={(i,j):{k:start[i]+end[j] for k,(start,end) in arms.items()
                          if start[i] is not None and end[j] is not None}
                   for j in range(1,n+1) for i in range(j)}
            a=measured(table,bands,allowed);b=separable(arms,bands,allowed)
            expected=brute(table,dates,deadlines,allowed,span)
            assert (a.cost if a else None)==(b.cost if b else None)==expected
            assert a==b
            greedy=fewest_contacts(dates,deadlines,allowed)
            ones={(i,j):{"live":1} for j in range(1,n+1) for i in range(j)}
            required=brute(ones,dates,deadlines,allowed,None)
            assert (len(greedy) if greedy is not None else None)==required
            runs+=1
    print("exhaustive contact comparisons",runs)


if __name__=="__main__": checks()
