"""Native subroot versions, timely snapshot schedules and retrospective subtree certificates."""

from bisect import bisect_right
from dataclasses import dataclass

from packed_digit_runs import require
from rank_integer_flow import SparseClosure


@dataclass(frozen=True, slots=True)
class Version:
    site: int
    birth: int
    children: tuple


class History:
    """An oracle of all possible terms in a fixed binary directory, including unpurchased ones."""

    def __init__(self, width, updates):
        require(type(width) is int and width > 0 and width & (width - 1) == 0, "nonbinary directory width")
        self.width = width
        self.dates = [[] for _ in range(2 * width)]
        self.ids = [[] for _ in self.dates]
        self.terms = []
        self.end = []
        self.horizon = 0
        self._create(0, range(2 * width - 1, 0, -1))
        for date, keys in enumerate(updates, 1):
            changed = set()
            for key in keys:
                require(type(key) is int and 0 <= key < width, "unknown updated slot")
                site = width + key
                while site and site not in changed:
                    changed.add(site)
                    site //= 2
            self._create(date, sorted(changed, reverse=True))
            self.horizon = date
        for site in range(1, 2 * width):
            self.end[self.ids[site][-1]] = self.horizon + 1

    def _create(self, date, sites):
        for site in sites:
            children = () if site >= self.width else (self.ids[2 * site][-1], self.ids[2 * site + 1][-1])
            if self.ids[site]:
                self.end[self.ids[site][-1]] = date
            self.dates[site].append(date)
            self.ids[site].append(len(self.terms))
            self.terms.append(Version(site, date, children))
            self.end.append(None)

    def term(self, date, site):
        require(0 <= date <= self.horizon and 1 <= site < 2 * self.width, "unknown subroot date/address")
        return self.ids[site][bisect_right(self.dates[site], date) - 1]

    def interval(self, site):
        require(1 <= site < 2 * self.width, "unknown directory site")
        depth = site.bit_length() - 1
        size = self.width >> depth
        left = (site - (1 << depth)) * size
        return left, left + size

    def closure(self, exact):
        touched = set()
        pending = list(exact)
        while pending:
            idx = pending.pop()
            if idx not in touched:
                touched.add(idx)
                pending.extend(self.terms[idx].children)
        return touched

    def price(self, licences):
        typed = {(date, site) for date, site in licences}
        materialized = self.closure(self.term(date, site) for date, site in typed)
        joins = sum(bool(self.terms[idx].children) for idx in materialized)
        return dict(licences=len(typed), joins=joins, leaves=len(materialized) - joins)


def snapshots(end, replay, delay):
    """Periodic logical release dates with one explicit final flush on an announced stop."""
    require(min(end, replay, delay) >= 0, "negative time")
    span = 1 + replay + delay
    selected = list(range(0, end + 1, span))
    if selected[-1] + replay < end:
        selected.append(end)
    return selected


def regular(history, replay, delay, shards):
    require(1 <= shards <= history.width and shards & (shards - 1) == 0, "invalid shard count")
    return [(t, site) for t in snapshots(history.horizon, replay, delay) for site in range(shards, 2 * shards)]


def renewals(birth, retirement, demands):
    """Minimum extra observed approvals of one immutable interval with a compulsory birth and close.

    A demand is (target cut, maximum forward replay, latest available evidence date).
    A retirement at d closes [birth,d) and certifies that whole prior version retrospectively.
    """
    require(birth >= 0 and (retirement is None or birth < retirement), "invalid lifecycle")
    unsatisfied = []
    for cut, replay, deadline in demands:
        require(birth <= cut <= deadline and replay >= 0 and (retirement is None or cut < retirement),
                "demand outside version or deadline")
        first = cut - replay
        if first <= birth or (retirement is not None and retirement <= deadline):
            continue
        unsatisfied.append((deadline, first))
    bought = []
    for deadline, first in sorted(unsatisfied):
        if not bought or bought[-1] < first:
            bought.append(deadline)
    return bought


def retired_cover(history, dates, keys, tariff):
    """Minimum-cost retrospectively source-approved stable subroots for a Cartesian demand calendar."""
    dates, keys = set(dates), set(keys)
    require(all(0 <= k < history.width for k in keys) and all(0 <= t <= history.horizon for t in dates),
            "invalid target calendar")
    if not keys or not dates:
        return 0, set()
    model = SparseClosure()
    prices, unavailable_path = [], []
    enter, leave = [], []
    for idx, version in enumerate(history.terms):
        price = tariff(idx, version)
        require(price is None or (type(price) is int and price >= 0), "invalid certificate tariff")
        prices.append(price)
        blocked = (any(unavailable_path[c] for c in version.children) if version.children
                   else version.site - history.width in keys)
        unavailable_path.append(price is None and blocked)
        a, b = model.node(price or 0), model.node(-(price or 0))
        enter.append(a)
        leave.append(b)
        model.arcs.append((b, a))
        if price is None:
            model.arcs.append((a, b))
        model.arcs.extend((b, enter[child]) for child in version.children)
    roots = {history.term(t, 1) for t in dates}
    if any(unavailable_path[v] for v in roots):
        return None
    model.fixed.extend((enter[v], True) for v in roots)
    # Reachability from these roots automatically filters leaf incarnations outside the selected dates.
    model.fixed.extend((leave[v], False) for k in keys for v in history.ids[history.width + k])
    score, side = model.solve(())
    chosen = {v for v in range(len(prices)) if side[enter[v]] and not side[leave[v]]}
    if (any(prices[v] is None for v in chosen) or any(side[a] and not side[b] for a, b in model.arcs)
            or any(side[v] != value for v, value in model.fixed)):
        return None
    require(score == sum(prices[v] for v in chosen), "incorrect subtree certificate charge")
    return score, chosen
