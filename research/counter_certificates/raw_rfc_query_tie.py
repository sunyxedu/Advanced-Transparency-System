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


@dataclass(frozen=True)
class Levels:
    kept:frozenset
    missing:tuple
    omitted_per_height:tuple
    kept_per_height:tuple
    missing_nonperfect:tuple


def level_frontier(plan,budgets,optimal=None):
    """Greedy on the nested calendar capacities: the same optimal cache minimizes every coarse tier's omissions."""
    prior=plan.solve(budgets) if optimal is None else optimal
    active=total_missing=0
    caps=[];nm=[]
    by_height=[{} for _ in range(plan.n.bit_length())]
    for t in range(len(plan.dates)):
        for i in plan.perfect_groups.get(t,()):
            h=plan.span_size(i).bit_length()-1
            by_height[h].setdefault(t,[]).append(i)
            active+=i not in prior.kept
        nm.append(prior.missing[t]-active)
        caps.append(budgets[t]-nm[-1])
    total_missing=active
    keep={i for i in prior.kept if i>=plan.perfect_count}
    omitted=[];counts=[]
    for indexed in by_height:
        total=sum(map(len,indexed.values()))
        amount=min(total,total_missing);seen=0
        for t,b in enumerate(caps):
            seen+=len(indexed.get(t,()))
            amount=min(amount,b+total-seen)
        require(amount>=0,"infeasible old raw level")
        remaining=total-amount
        counts.append(remaining);omitted.append(amount)
        seen=0
        for t in range(len(caps)):
            ids=indexed.get(t,())
            take=min(remaining,len(ids));keep.update(ids[:take]);remaining-=take;seen+=len(ids)
            caps[t]-=max(0,amount-(total-seen))
        total_missing-=amount
    require(not total_missing and len(keep)==len(prior.kept),"lost the ordinary optimum")
    actual=plan.active_counts(keep)
    require(all(a<=b for a,b in zip(actual,budgets,strict=True)),"invalid native level frontiers")
    return Levels(frozenset(keep),tuple(actual),tuple(omitted),tuple(counts),tuple(nm))
