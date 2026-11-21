"""Compare genuinely online releases to the offline optimum, including out-of-order deadlines."""

import json
from itertools import product
from random import Random

from online_prefix_deadlines import OnlinePrefixDeadlines
from prefix_certification_delay import weighted_deadlines
from prefix_compaction_cost import weighted_optimum


def check(weights, deadlines, slots):
    service = OnlinePrefixDeadlines(slots)
    releases = []
    for weight, due in zip(weights, deadlines, strict=True):
        new = service.append(weight, due)
        if new is not None:
            releases.append(new)
    final = service.finish()
    if final is not None:
        releases.append(final)
    assert service.finish() is None
    count = len(weights)
    due = [min(count, d) for d in deadlines]
    optimum, _ = weighted_deadlines(weights, slots, due)
    costs = []
    owners = [[], []]
    previous = 0
    total = 0
    for group, release in enumerate(releases):
        assert release.last_group == group and release.batch_start == previous < release.batch_stop
        assert all(d >= release.batch_stop for d in due[previous:release.batch_stop])
        costs.append(sum(weights[previous:release.batch_stop]))
        assert release.work == sum(costs[i] for i in release.groups())
        total += release.work
        lane = owners[group % 2]
        while lane and lane[-1].first_group >= release.first_group:
            lane.pop()
        lane.append(release)
        assert len(lane) <= slots
        # Both lists are live. Their union covers even the last unit, exactly once, in true order.
        groups = sorted(i for active in owners for cert in active for i in cert.groups())
        assert groups == list(range(group + 1))
        previous = release.batch_stop
    assert previous == count
    subproblems = sum(weighted_optimum(costs[p::2], slots)[0] for p in (0, 1))
    assert subproblems <= optimum and total <= slots * subproblems

    # A distinct certificate release time is needed in every outstanding [cut, deadline].
    min_releases = [0]
    for stop in range(1, count + 1):
        min_releases.append(1 + min(min_releases[start] for start in range(stop)
                                    if min(due[start:stop]) >= stop))
    assert len(releases) == min_releases[-1]
    return [tuple(x.groups()) for x in releases]


def main():
    cases = 0
    for count in range(6):
        for due in product(*(range(i, count + 1) for i in range(1, count + 1))):
            for slots in (1, 2, 3):
                for weights in ([1] * count, [1 << (i % 3) for i in range(count)],
                                [10 if i % 2 == 0 else 1 for i in range(count)]):
                    check(weights, due, slots)
                    cases += 1
    random = Random(9162)
    for _ in range(200):
        count = random.randrange(1, 27)
        due = [i + random.choice((0, 1, 4, count, count + 9)) for i in range(1, count + 1)]
        weights = [random.randrange(1, 701) for _ in range(count)]
        check(weights, due, random.randrange(1, 5))
    crossed = check([2, 6, 1, 8, 9, 2], [1, 2, 3, 4, 5, 6], 1)
    assert (0, 2, 4) in crossed and (1, 3, 5) in crossed
    closed = OnlinePrefixDeadlines(1)
    for w, d in ((0, 1), (1, False), (1, -1)):
        try:
            closed.append(w, d)
        except ValueError:
            pass
        else:
            raise AssertionError((w, d))
    assert closed.arrived == 0 and closed.finish() is None
    try:
        closed.append(3, 1)
    except ValueError:
        pass
    else:
        raise AssertionError('closed trace accepted new work')
    print(json.dumps(dict(exhaustive=cases, additional=200, interleaved_example=crossed)))


if __name__ == '__main__':
    main()
