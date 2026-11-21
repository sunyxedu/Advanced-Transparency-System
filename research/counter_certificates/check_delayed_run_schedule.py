"""Verify ready cover selection, sparse service calendars and actual deadlines independently."""

from collections import Counter
import json

import delayed_run_schedule as runs
from immutable_run_forest import capacity_ladder


def covers(degree):
    live = {}
    lookups = promotions = 0
    for t in range(1, degree + 1):
        merge = runs.promotion(t, degree)
        if merge:
            for child in merge.halves():
                assert live.pop(child.slot) == child
            assert merge.slot not in live
            live[merge.slot] = merge
            promotions += 1
        single = runs.Span(t-1, 0)
        assert single.slot not in live
        live[single.slot] = single
        previous = 0
        for span in sorted(live.values(), key=lambda item: item.start):
            assert span.start == previous
            previous += span.width
            for i in range(span.start, previous):
                assert runs.locate(t, degree, i) == span
                lookups += 1
        assert previous == t
    return lookups, promotions


def clocks(m, b, groups):
    clock = runs.Clock(m, b)
    steps = Counter()
    finished = 0
    maximum = 0
    for time in range(clock.stride, groups*m*b+1, clock.stride):
        k, tickets = clock.tickets(time)
        maximum = max(maximum, len(tickets))
        for ticket in tickets:
            height, offset = divmod(ticket, clock.lane)
            if height == 0 and offset < clock.header_size and k:
                steps[k, "header"] += 1
            elif height:
                start = clock.job(k, height)
                if start is not None:
                    steps[start, height] += 1
        if time % m == 0:
            if k:
                assert steps[k, "header"] == clock.header_size
            group, last = divmod(time//m-1, b)
            promoted = runs.promotion(last+1, b)
            if promoted:
                work = steps.pop((group*b+promoted.start, promoted.height))
                assert work == (promoted.width//2)*clock.lane and work >= promoted.width*promoted.height
                finished += 1
    return dict(child=m, degree=b, max_tickets=maximum, completed_jobs=finished)


def check():
    geometry = [covers(1 << h) for h in range(1, 11)]
    schedules = [clocks(m, b, 2) for m,b in ((1,2), (2,4), (16,4), (128,16), (1024,32))]
    rates = []
    for horizon in (2**16, 2**32, 2**48, 2**63):
        sizes = capacity_ladder(horizon)
        rank_clocks = [runs.Clock(m, n//m) for m,n in zip(sizes,sizes[1:])]
        ranks = sum(horizon//c.stride for c in rank_clocks)
        largest = max((c.wheel+c.slots-1)//c.slots for c in rank_clocks)
        assert ranks <= 8*horizon and largest <= 33
        rates.append(dict(horizon=horizon, ranks=len(rank_clocks), due_visits=ranks, max_tickets_per_due_rank=largest))
    return dict(historical_positions=sum(v[0] for v in geometry), distinct_promotions=sum(v[1] for v in geometry),
                service=schedules, standard_ladders=rates)


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
