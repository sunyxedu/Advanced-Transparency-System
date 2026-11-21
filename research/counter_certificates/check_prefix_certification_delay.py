"""Check the delayed-prefix bounds using arbitrary subset libraries and explicit release times."""

import json
from itertools import combinations

from check_prefix_library import subset_covers
from prefix_certification_delay import certificate_intervals, delayed_cost
from prefix_compaction_cost import weighted_optimum


def verify_plan(count, slots, delay):
    intervals = certificate_intervals(count, slots, delay)
    stack = []
    last = 0
    work = 0
    for start, stop in intervals:
        assert last < stop <= min(count, last + delay + 1)
        while stack and stack[-1][0] >= start:
            stack.pop()
        assert (stack[-1][1] if stack else 0) == start
        stack.append((start, stop))
        assert len(stack) <= slots
        # Every cut inside the batch is covered at stop, and by its own deadline.
        assert stop <= last + 1 + delay
        # Immediate service can instead disclose only the unfinished batch up to this cut.
        assert stop - last - 1 <= delay
        work += stop - start
        last = stop
    assert last == count
    assert len(intervals) == (count + delay) // (delay + 1)
    assert work == delayed_cost(count, slots, delay)


def exhaustive(count):
    """Enumerate even overlapping, noncontiguous proofs with incomplete future coverage."""
    optima = {}
    for family, answers in enumerate(subset_covers(count)):
        if answers[-1] < 0:
            continue
        packs = [i for i in range(1, 1 << count) if family & (1 << (i - 1))]
        work = sum(mask.bit_count() for mask in packs)
        heads = len(packs)
        for delay in range(count):
            peak = 0
            for cut in range(1, count + 1):
                prefix = (1 << cut) - 1
                future = min(count - cut, delay)
                options = [answers[prefix | (extra << cut)] for extra in range(1 << future)]
                available = [used.bit_count() for used in options if used >= 0]
                if not available:
                    break
                peak = max(peak, min(available))
            else:
                for slots in range(peak, count + 1):
                    key = slots, delay
                    old_work, old_heads = optima.get(key, (float('inf'), float('inf')))
                    optima[key] = min(work, old_work), min(heads, old_heads)
    for slots in range(1, count + 1):
        for delay in range(count):
            assert optima[slots, delay] == (delayed_cost(count, slots, delay),
                                            (count + delay) // (delay + 1))
    return len(optima)


def check_small_remainder(count, slots, delay):
    """Search all libraries cheaper than the constructed plan, including noninterval packs."""
    limit = sum(stop - start for start, stop in certificate_intervals(count, slots, delay))
    all_units = (1 << count) - 1
    candidates = sorted(range(1, 1 << count), key=int.bit_count)
    fixed = []
    complete_families = 0

    def visit(first, union, work):
        nonlocal complete_families
        if union == all_units:
            complete_families += 1
            unions = {0}
            for size in range(1, min(slots, len(fixed)) + 1):
                for members in combinations(fixed, size):
                    coverage = 0
                    for mask in members:
                        coverage |= mask
                    unions.add(coverage)
            # At least one requested prefix is unavailable under this budget.
            for cut in range(1, count + 1):
                prefix = (1 << cut) - 1
                deadline = min(count, cut + delay)
                if not any(mask & prefix == prefix and mask.bit_length() <= deadline for mask in unions):
                    break
            else:
                raise AssertionError((count, slots, delay, fixed.copy(), work, limit))
        for i in range(first, len(candidates)):
            mask = candidates[i]
            price = work + mask.bit_count()
            if price >= limit:
                break
            new_union = union | mask
            if price + (all_units ^ new_union).bit_count() >= limit:
                continue
            fixed.append(mask)
            visit(i + 1, new_union, price)
            fixed.pop()

    visit(0, 0, 0)
    return complete_families


def main():
    plans = 0
    for count in range(70):
        for slots in (1, 2, 3, 4, 7, 20, 100):
            for delay in (*range(12), 31, 72):
                verify_plan(count, slots, delay)
                plans += 1
    exact = sum(exhaustive(count) for count in range(1, 5))
    smaller = sum(check_small_remainder(n, 2, 1) for n in (5, 6, 7))
    # A short last batch misses the optimum even with optimal merges for that partition.
    assert weighted_optimum((2, 2, 1), 2)[0] == 7
    assert delayed_cost(5, 2, 1) == 6
    for args in ((-1, 1, 1), (2, 0, 1), (2, 1, -1), (0, True, 0), (1, 1, 0.5)):
        for operation in (delayed_cost, certificate_intervals):
            try:
                operation(*args)
            except ValueError:
                pass
            else:
                raise AssertionError((operation.__name__, args))
    print(json.dumps(dict(plans=plans, unrestricted_optima=exact, cheaper_full_libraries=smaller,
                          best_five=certificate_intervals(5, 2, 1), work_five=6, last_short_work=7)))


if __name__ == '__main__':
    main()
