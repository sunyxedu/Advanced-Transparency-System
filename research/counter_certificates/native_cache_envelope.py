"""Recover and check every integer worst-case reconstruction budget using actual old-date certificates."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass

from lifetime_cache_frontier import _calendar, hit_count, minimum_cache, missing_counts


@dataclass(frozen=True)
class Segment:
    first: int
    last: int
    union: int
    dates: tuple

    def words(self,budget):
        return self.union-budget*len(self.dates)


def frontier(periods, epochs):
    active = missing_counts(periods,bytearray(len(periods)),epochs)
    limit = max(active,default=0)
    weights = {interval:-n for interval,n in Counter(periods).items()}
    evaluated = {}

    def support(b):
        if b not in evaluated:
            neg,dates = _calendar(weights,[b]*epochs,())
            evaluated[b] = Segment(b,b,-neg+b*len(dates),tuple(dates))
        return evaluated[b]

    segments = []
    pending = [(0,limit)]
    while pending:
        lo,hi = pending.pop()
        left,right = support(lo),support(hi)
        if left.words(hi)==right.words(hi):
            used = left
        elif right.words(lo)==left.words(lo):
            used = right
        else:
            mid = (lo+hi)//2
            pending.extend(((mid+1,hi),(lo,mid)))
            continue
        if segments and (segments[-1].union,len(segments[-1].dates))==(used.union,len(used.dates)):
            previous = segments.pop()
            segments.append(Segment(previous.first,hi,previous.union,previous.dates))
        else:
            segments.append(Segment(lo,hi,used.union,used.dates))
    return segments,len(evaluated)


def verify_frontier(periods, epochs, segments):
    max_live = max(missing_counts(periods,bytearray(len(periods)),epochs),default=0)
    next_budget = 0
    checked = {}
    for s in segments:
        if not (s.first==next_budget and s.first<=s.last<=max_live and
                all(0<=t<epochs for t in s.dates) and hit_count(periods,s.dates)==s.union):
            raise ValueError("bad original date range or lower-bound union")
        for b in {s.first,s.last}:
            if b not in checked:
                mask = minimum_cache(periods,[b]*epochs)
                if any(m>b for m in missing_counts(periods,mask,epochs)):
                    raise ValueError("endpoint upper bound violates a recovery budget")
                checked[b] = sum(mask)
            if s.words(b)!=checked[b]:
                raise ValueError("an endpoint upper bound does not match the date witness")
        next_budget = s.last+1
    if next_budget!=max_live+1:
        raise ValueError("incomplete certified recovery frontier")
    return len(checked)


def words_for_budget(segments, budget):
    if type(budget) is not int or budget<0 or not segments:
        raise ValueError("invalid calendar or hash budget")
    if budget>segments[-1].last:
        return 0
    i = bisect_left(segments,budget,key=lambda s:s.last)
    return segments[i].words(budget)


def budget_for_words(segments, words):
    if type(words) is not int or words<0 or not segments:
        raise ValueError("invalid calendar or storage budget")
    low,high = -1,segments[-1].last
    while high-low>1:
        mid=(low+high)//2
        if words_for_budget(segments,mid)<=words:
            high=mid
        else:
            low=mid
    return high
