"""Choose native RFC subtree hashes for uniform positions at arbitrarily weighted issued heads."""

from dataclasses import dataclass
from fractions import Fraction

from packed_digit_runs import require


def date_groups(dates, masses):
    require(len(dates) == len(masses) > 0 and type(dates[-1]) is int and dates[-1] > 0,
            'expected a nonempty calendar')
    heights = dates[-1].bit_length()
    values = [Fraction(0)]*heights
    ends = [0]*heights
    previous = 0
    mass = Fraction(0)
    for n, m in zip(dates, masses, strict=True):
        value = Fraction(m)
        require(type(n) is int and previous < n <= dates[-1] and value >= 0,
                'expected increasing positive heads and nonnegative release mass')
        previous = n
        mass += value
        j = n.bit_length()-1
        if j and value:
            values[j] += (1 << j)*value
            ends[j] = n
    require(mass > 0, 'empty release law')
    return [v/mass for v in values], ends


def lower_root_power(weight):
    exponent = weight.numerator.bit_length() - weight.denominator.bit_length()
    if weight < Fraction(2)**exponent:
        exponent -= 1
    return Fraction(2)**(exponent//2)


def invest(ordered, groups, budget):
    """Round the continuous optimum for powers-of-two approximations of sqrt(weight)."""
    require(type(budget) is int and budget >= 0, 'invalid allocation')
    result = [0]*groups
    if not budget:
        return result
    level_sum = Fraction(0)
    count = 0
    for u, _ in ordered:
        if u*(budget+count) <= level_sum:
            break
        level_sum += u
        count += 1
    for u, i in ordered[:count]:
        result[i] = (u*(budget+count))//level_sum - 1
    require(min(result, default=0) >= 0 and sum(result) <= budget, 'invalid rounded shell investment')
    return result


def stored_prefixes(ends, investment):
    limits = [0]*len(ends)
    for j, (end, slots) in enumerate(zip(ends, investment, strict=True)):
        if slots:
            height = max(0, j+1-slots.bit_length())
            limits[height] = max(limits[height], end)
    for h in range(1, len(limits)):
        limits[h] = max(limits[h], limits[h-1])
    return limits


def fit_shared_prefixes(ends, maximum, budget, allocate):
    def layout(virtual):
        investment = allocate(virtual)
        limits = stored_prefixes(ends, investment)
        return investment, limits, sum(end >> h for h,end in enumerate(limits))
    # Virtual date-group investments may cover the same native digest.
    slots = min(budget, 2*maximum)
    low, high = slots//4, 4*slots+1
    while low+1 < high:
        middle = (low+high)//2
        if layout(middle)[2] <= slots:
            low = middle
        else:
            high = middle
    investment, limits, count = layout(low)
    kept = frozenset((start, 1 << h) for h,end in enumerate(limits)
                     for start in range(0, end-(1 << h)+1, 1 << h))
    require(len(kept) == count <= budget, 'incorrect native calendar storage')
    return tuple(investment), kept


@dataclass(frozen=True)
class CalendarSplit:
    maximum: int
    budget: int
    weights: tuple
    investment: tuple
    addresses: frozenset

    @classmethod
    def build(cls, dates, masses, budget):
        require(type(budget) is int and budget >= 0, 'invalid native storage budget')
        weights, ends = date_groups(dates, masses)
        ordered = sorted(((lower_root_power(w),i) for i,w in enumerate(weights) if w), reverse=True)
        investment, kept = fit_shared_prefixes(ends, dates[-1], budget,
                                               lambda b: invest(ordered, len(ends), b))
        return cls(dates[-1], budget, tuple(weights), investment, kept)
