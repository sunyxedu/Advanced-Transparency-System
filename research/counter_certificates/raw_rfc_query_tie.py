"""At an exact raw snapshot optimum, minimize expensive perfect omissions and bound individual RFC queries."""

from dataclasses import dataclass
from packed_digit_runs import require


@dataclass(frozen=True)
class Tie:
    kept:frozenset
    missing:tuple
    expensive_omitted:int
    all_omitted:int
    cheap_width:int
    missing_nonperfect:tuple


def select(plan,budgets,optimal=None,*,cheap_width=2):
    """Keep the latest missing items in each class. Any chosen nonperfect sub-DAG is left licensed as before."""
    require(type(cheap_width)is int and cheap_width>=2 and not cheap_width&(cheap_width-1),"invalid implicit raw tier")
    original=plan.solve(budgets) if optimal is None else optimal
    allowed=[[] for _ in plan.dates];costly=[[] for _ in plan.dates];active=0
    missed=[]
    for t in range(len(plan.dates)):
        ids=plan.perfect_groups.get(t,())
        active+=sum(i not in original.kept for i in ids)
        missed.append(original.missing[t]-active)
        for i in ids:
            (allowed[t] if plan.span_size(i)<cheap_width else costly[t]).append(i)
    small=sum(map(len,allowed));large=sum(map(len,costly))
    mass=active;lower=max(0,mass-small);upper=min(mass,large)
    a=b=0
    for t,cap in enumerate(budgets):
        a+=len(allowed[t]);b+=len(costly[t])
        remaining=cap-missed[t]
        require(remaining>=0 and mass-(small+large-a-b)<=remaining,"old native optimum is infeasible")
        lower=max(lower,mass-(small-a)-remaining)
        upper=min(upper,(large-b)+remaining)
    require(lower<=upper,"incompatible two-class prefix capacities")
    keep={i for i in original.kept if i>=plan.perfect_count}
    amount=[small-(mass-lower),large-lower]
    for j,buckets in enumerate((allowed,costly)):
        for rows in buckets:
            use=min(amount[j],len(rows));keep.update(rows[:use]);amount[j]-=use
            if not amount[j]:break
    missing=plan.active_counts(keep)
    require(len(keep)==len(original.kept) and all(a<=b for a,b in zip(missing,budgets)),"failed to keep the original optimum")
    return Tie(frozenset(keep),tuple(missing),lower,mass,cheap_width,tuple(missed))
