"""Count native Merkle² absence digests and minimize peak cost at published cuts."""

from fractions import Fraction
from math import comb


def absence_hashes_at_cuts(routed_keys, query):
    """Yield the full-prefix count at every insertion for one absent routed key."""
    if query < 0:
        raise ValueError("expected an unsigned routed query")
    peaks = []
    total = 0
    for key in routed_keys:
        if key < 0 or key == query:
            raise ValueError("expected an unsigned routed key different from the query")
        differing_bit = (key ^ query).bit_length() - 1
        classes = 1 << differing_bit
        height = 0
        while peaks and peaks[-1][0] == height:
            _, left_classes, previous_cost = peaks.pop()
            total -= previous_cost
            classes |= left_classes
            height += 1
        # The singleton uses a content hash. Other roots also disclose both children.
        cost = classes.bit_count() + (2 if height else 0)
        peaks.append((height, classes, cost))
        total += cost
        yield total


def distinct_peak_expectation(width, height):
    """Exact rational expectation for distinct uniform routed IDs excluding the query.

    This finite-population formula computes potentially very large binomial integers.
    """
    if not 0 <= height < width:
        raise ValueError("expected a positive width and room for the absent query")
    if not height:
        return Fraction(1)
    population = (1 << width) - 1
    count = 1 << height
    choices = comb(population, count)
    missed = sum(comb(population - (1 << bit), count) for bit in range(width))
    return 2 + width - Fraction(missed, choices)


def fixed_count_minimax(horizon, publications, prices=None):
    """Minimize the largest integer peak price over distinct positive cuts including horizon."""
    if type(horizon) is not int or type(publications) is not int or horizon < 0:
        raise ValueError("invalid horizon or publication count")
    if horizon == 0 and publications == 0:
        return 0
    if not 1 <= publications <= horizon:
        raise ValueError("infeasible number of distinct positive tree sizes")

    height = horizon.bit_length()
    prices = tuple(range(1, height+1)) if prices is None else prices[:height]
    if len(prices) != height or any(type(price) is not int or price < 0 for price in prices):
        raise ValueError("expected one nonnegative integer price for each peak height")
    if publications == 1:
        return sum(price for bit, price in enumerate(prices) if horizon & (1 << bit))

    # Process binary prefixes already below horizon. A bit kept equal has
    # just one prefix; its cost is tracked separately in exact_cost.
    smaller = [0]*(sum(prices)+1)
    exact_cost = 0
    processed = 0
    for bit in reversed(range(height)):
        weight = prices[bit]
        for cost in range(processed, -1, -1):
            smaller[cost+weight] += smaller[cost]
        if horizon & (1 << bit):
            smaller[exact_cost] += 1
            exact_cost += weight
        processed += weight

    # Drop the empty mask even if some positive sizes have zero total price.
    smaller[0] -= 1
    left = publications-1
    for cost, multiplicity in enumerate(smaller):
        left -= multiplicity
        if left <= 0:
            return max(cost, exact_cost)
    raise AssertionError("missing positive size below the horizon")


def cheapest_tail_mask(lower, prices):
    """Minimize the sum of set-bit prices over [lower, 2**len(prices))."""
    if not 0 <= lower < (1 << len(prices)) or any(price < 0 for price in prices):
        raise ValueError("invalid mask interval or negative peak price")
    best = lower
    cost = sum(price for bit, price in enumerate(prices) if lower & (1 << bit))
    higher_mask = 0
    higher_cost = 0
    for bit in reversed(range(len(prices))):
        place = 1 << bit
        if lower & place:
            higher_mask |= place
            higher_cost += prices[bit]
        else:
            candidate = higher_mask | place
            candidate_cost = higher_cost + prices[bit]
            if (candidate_cost, candidate) < (cost, best):
                best = candidate
                cost = candidate_cost
    return best, cost


def optimal_publication_cycle(gap, prices):
    """Return a period and one optional offset for a horizon-independent calendar.

    Publish at each period boundary and nonzero offset, and at any final size.
    Only prices for heights below the period are needed. The worst price is
    simultaneously minimal at every stopping size for any nonnegative higher prices.
    """
    if gap < 1:
        raise ValueError("expected a positive gap")
    bits = (gap - 1).bit_length()
    if len(prices) < bits:
        raise ValueError("missing prices for peaks below the publication period")
    period = 1 << bits
    offset, _ = cheapest_tail_mask(period - gap, prices[:bits])
    return period, offset


def optimal_calendar(horizon, gap, prices):
    """Return the minimum worst price and a compact schedule of (block size, mask).

    Each immutable peak of height h is charged prices[h]. In each block publish
    the positive submasks of its mask in order, then the full block endpoint.
    """
    heights = horizon.bit_length()
    if horizon < 0 or gap < 1 or len(prices) < heights:
        raise ValueError("invalid horizon, gap, or price table length")
    prices = prices[:heights]
    if any(price < 0 for price in prices):
        raise ValueError("peak prices must be nonnegative")
    if not horizon:
        return 0, []
    gap = min(gap, horizon)
    width = (gap - 1).bit_length()
    low_mask, low_cost = cheapest_tail_mask((1 << width) - gap, prices[:width])
    prefix = [0]
    for price in prices:
        prefix.append(prefix[-1] + price)

    worst = 0
    blocks = []
    previous = 0
    for h in reversed(range(heights)):
        size = 1 << h
        if not horizon & size:
            continue
        mask = 0
        last_price = 0
        if size > gap:
            # Every size in the last required window has the same higher bits.
            mask = (size - (1 << width)) | low_mask
            last_price = prefix[h] - prefix[width] + low_cost
        worst = max(worst, previous + max(prices[h], last_price))
        blocks.append((size, mask))
        previous += prices[h]
    return worst, blocks


def published_sizes(blocks):
    """Expand a compact calendar as a stream, including genesis."""
    start = 0
    yield start
    for size, mask in blocks:
        submask = 0
        while submask != mask:
            submask = (submask - mask) & mask
            yield start + submask
        start += size
        yield start
