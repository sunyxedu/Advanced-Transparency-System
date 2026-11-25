"""Lower-bound unrestricted historical native storage by independent bounded-depth copies of actual jobs."""

from fractions import Fraction

from packed_digit_runs import require


def apportion(total, positive):
    mass = sum(positive)
    if mass == 0:
        quotient, remainder = divmod(total, len(positive))
        return [quotient + (i < remainder) for i in range(len(positive))]
    # Cumulative rounding gives exactly the total and less than one unit of prefix error.
    values = []
    partial = before = 0
    for v in positive:
        partial += v
        after = total * partial // mass
        values.append(after - before)
        before = after
    return values


def cone_bound(jobs, budget, price, *, prepaid=(), depth=3, rounds=32, grid=4096, record=False):
    price = Fraction(price)
    paid = set(prepaid)
    require(price > 0 and depth > 0 and rounds > 0 and grid > 0 and budget >= 0,
            "invalid storage price, depth, quota or precision")
    q, d = price.numerator, price.denominator
    direct, children, roots = [], [], []
    copies = [[] for _ in jobs.child]

    def build(node, remaining, rate):
        if node in paid or not remaining:
            return None
        sub = []
        for c in jobs.child[node]:
            child = build(c, remaining - 1, rate)
            if child is not None:
                sub.append(child)
        i = len(direct)
        direct.append(rate * jobs.weights[node])
        children.append(tuple(sub))
        copies[node].append(i)
        return i

    for node, rate in enumerate(jobs.base):
        if rate > 0 and node not in paid:
            roots.append(build(node, depth, rate * d * grid))

    groups = [group for group in copies if group]
    shares = [0] * len(direct)
    for group in groups:
        for c, a in zip(group, apportion(grid, [direct[i] for i in group]), strict=True):
            shares[c] = a
    best = None
    saved = []
    trajectory = []
    damp = (1 << depth) - 1
    for _ in range(rounds):
        active = []
        bypass = []
        for i, kids in enumerate(children):
            step = direct[i] + sum(active[c] for c in kids)
            bypass.append(step)
            active.append(min(step, q * shares[i]))
        bound = sum(active[r] for r in roots) - q * grid * budget
        if best is None or bound > best:
            best = bound
            if record:
                saved = shares.copy()
        trajectory.append(Fraction(bound, grid * d))
        slack = [None] * len(direct)
        for i in reversed(range(len(children))):
            cap = q * shares[i] if slack[i] is None else min(slack[i], q * shares[i])
            for child in children[i]:
                slack[child] = max(0, cap - (bypass[i] - active[child]))
            slack[i] = bypass[i] if slack[i] is None else min(slack[i], bypass[i])
        changed = 0
        for group in groups:
            if len(group) == 1:
                continue
            desired = apportion(grid, [slack[c] for c in group])
            # Mix the old and coordinate-optimal vectors, rounding while preserving their exact sum.
            cumulative = previous = 0
            for c, target in zip(group, desired, strict=True):
                cumulative += (damp - 1) * shares[c] + target
                current = cumulative // damp
                after = current - previous
                changed += after != shares[c]
                shares[c] = after
                previous = current
        if not changed:
            break
    return Fraction(best, grid * d), dict(copies=len(children), sources=len(roots),
                                         steps=len(trajectory), trajectory=trajectory, shares=saved)
